package photonlinux

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/HiggsNet/photon/pkg/transport/ipsec"
)

type observedXFRMDriver struct {
	ipsec.DryRunDriver
	linkState *ipsec.XFRMLinkState
}

func (d *observedXFRMDriver) InspectLink(_ context.Context, spec ipsec.TransportLinkSpec) (ipsec.XFRMLinkState, error) {
	if d.linkState != nil {
		return *d.linkState, nil
	}
	state := ipsec.XFRMLinkState{
		NetNS:           ipsec.NetNSSpec{Kind: ipsec.NetNSName, Name: spec.NetNS}.Normalized(),
		NamespaceExists: true,
		InterfaceExists: true,
	}
	if spec.LocalTunnelAddr.IsValid() {
		state.Addresses = []netip.Prefix{netip.PrefixFrom(spec.LocalTunnelAddr, 128)}
	}
	return state, nil
}

type batchObservedIPsecDriver struct {
	observedXFRMDriver
	batchErr           error
	batchCalls         int
	inspectCalls       int
	filterCalls        int
	observedEnsureCall int
}

func (d *batchObservedIPsecDriver) InspectLinks(_ context.Context, specs []ipsec.TransportLinkSpec, _ []ipsec.NetNSSpec) ([]ipsec.XFRMLinkState, []ipsec.XFRMLinkState, error) {
	d.batchCalls++
	if d.batchErr != nil {
		return nil, nil, d.batchErr
	}
	states := make([]ipsec.XFRMLinkState, len(specs))
	for i, spec := range specs {
		states[i] = healthyObservedXFRMState(spec)
	}
	inventory := append([]ipsec.XFRMLinkState(nil), states...)
	return states, inventory, nil
}

func (d *batchObservedIPsecDriver) InspectLink(ctx context.Context, spec ipsec.TransportLinkSpec) (ipsec.XFRMLinkState, error) {
	d.inspectCalls++
	return d.observedXFRMDriver.InspectLink(ctx, spec)
}

func (d *batchObservedIPsecDriver) FilterSAsWithMissingLinks(_ context.Context, _ []ipsec.TransportLinkSpec, sas []ipsec.SAState) ([]ipsec.SAState, map[string]ipsec.TransportLinkSpec, error) {
	d.filterCalls++
	return sas, nil, nil
}

func (d *batchObservedIPsecDriver) EnsureObservedInterfaces(context.Context, []ipsec.XFRMObservedInterface) error {
	d.observedEnsureCall++
	return nil
}

func healthyObservedXFRMState(spec ipsec.TransportLinkSpec) ipsec.XFRMLinkState {
	state := ipsec.XFRMLinkState{
		NetNS:                    ipsec.NetNSSpec{Kind: ipsec.NetNSName, Name: spec.NetNS}.Normalized(),
		NamespaceExists:          true,
		InterfaceExists:          true,
		FlagsKnown:               true,
		InterfaceUp:              true,
		Multicast:                true,
		IPv6AddrGenModeKnown:     true,
		IPv6AddrGenDisabled:      true,
		NamespaceForwardingKnown: true,
		NamespaceForwarding:      true,
		InterfaceForwardingKnown: true,
		InterfaceForwarding:      true,
	}
	if spec.LocalTunnelAddr.IsValid() {
		state.Addresses = []netip.Prefix{netip.PrefixFrom(spec.LocalTunnelAddr, 128)}
	}
	return state
}

func TestXFRMReconcileReusesHealthyBatchObservation(t *testing.T) {
	spec := ipsec.TransportLinkSpec{
		LocalZone:       "node-a.catofes.",
		PeerZone:        "node-b.catofes.",
		OverlayID:       "main",
		TransportID:     "ipsec-main-ab",
		InterfaceName:   "phx1",
		NetNS:           "photon",
		LocalTunnelAddr: netip.MustParseAddr("fe80::1"),
	}
	inst := ipsec.NewLinkInstance(spec, ipsec.LinkStateUp, time.Unix(4000, 0))
	driver := &batchObservedIPsecDriver{}
	platformDriver := mustNewLinuxDriver(t, LinuxDriverOptions{IPsecDriver: driver, XFRMDriver: driver})
	instances := map[string]ipsec.LinkInstance{inst.ID: inst}

	observed, err := platformDriver.ObserveXFRMLinks(context.Background(), []ipsec.TransportLinkSpec{spec}, instances, nil)
	if err != nil {
		t.Fatalf("ObserveXFRMLinks: %v", err)
	}
	if observed == nil || driver.batchCalls != 1 {
		t.Fatalf("batch observation = %v, calls = %d", observed, driver.batchCalls)
	}
	if _, missing, _, err := platformDriver.FilterSAsWithMissingXFRMLinks(context.Background(), []ipsec.TransportLinkSpec{spec}, instances, nil, observed); err != nil {
		t.Fatalf("filterSAsWithMissingXFRMLinks: %v", err)
	} else if len(missing) != 0 {
		t.Fatalf("missing = %+v, want none", missing)
	}
	if err := platformDriver.MaintainXFRMInterfaces(context.Background(), []ipsec.TransportLinkSpec{spec}, instances, []ipsec.ReconcileAction{{Action: ipsec.ReconcileActionNoop, Instance: &inst}}, nil, nil, observed); err != nil {
		t.Fatalf("maintainExistingXFRMInterfaces: %v", err)
	}
	if driver.inspectCalls != 0 || driver.observedEnsureCall != 0 || len(driver.Interfaces) != 0 || len(driver.Addresses) != 0 {
		t.Fatalf("healthy batch caused work: inspect=%d ensure=%d interfaces=%v addresses=%v", driver.inspectCalls, driver.observedEnsureCall, driver.Interfaces, driver.Addresses)
	}
}

func TestXFRMReconcileFallsBackWhenBatchObservationFails(t *testing.T) {
	spec := ipsec.TransportLinkSpec{TransportID: "ipsec-main-ab", InterfaceName: "phx1", NetNS: "photon", LocalTunnelAddr: netip.MustParseAddr("fe80::1")}
	inst := ipsec.NewLinkInstance(spec, ipsec.LinkStateUp, time.Unix(4000, 0))
	driver := &batchObservedIPsecDriver{batchErr: errors.New("unsupported iproute2 JSON")}
	platformDriver := mustNewLinuxDriver(t, LinuxDriverOptions{IPsecDriver: driver, XFRMDriver: driver})
	instances := map[string]ipsec.LinkInstance{inst.ID: inst}

	observed, err := platformDriver.ObserveXFRMLinks(context.Background(), []ipsec.TransportLinkSpec{spec}, instances, nil)
	if err != nil {
		t.Fatalf("ObserveXFRMLinks: %v", err)
	}
	if observed != nil {
		t.Fatal("failed batch observation should return nil for fail-closed fallback")
	}
	if _, _, _, err := platformDriver.FilterSAsWithMissingXFRMLinks(context.Background(), []ipsec.TransportLinkSpec{spec}, instances, nil, observed); err != nil {
		t.Fatalf("fallback filter: %v", err)
	}
	if driver.inspectCalls == 0 {
		t.Fatal("fallback did not use per-interface inspection")
	}
	if _, _, _, err := platformDriver.FilterSAsWithMissingXFRMLinks(t.Context(), []ipsec.TransportLinkSpec{spec}, nil, nil, observed); err != nil {
		t.Fatalf("cold-start fallback filter: %v", err)
	}
	if driver.filterCalls != 1 {
		t.Fatalf("cold-start fallback filter calls = %d, want 1", driver.filterCalls)
	}
}

func TestXFRMReconcileColdStartReusesBatchObservation(t *testing.T) {
	present := ipsec.TransportLinkSpec{
		TransportID: "ipsec-present", InterfaceName: "phx1", NetNS: "photon",
		XFRMIfID: 1, LocalTunnelAddr: netip.MustParseAddr("fe80::1"),
	}
	absent := ipsec.TransportLinkSpec{
		TransportID: "ipsec-absent", InterfaceName: "phx2", NetNS: "photon",
		XFRMIfID: 2, LocalTunnelAddr: netip.MustParseAddr("fe80::2"),
	}
	desired := []ipsec.TransportLinkSpec{present, absent}
	driver := &batchObservedIPsecDriver{}
	platform := mustNewLinuxDriver(t, LinuxDriverOptions{IPsecDriver: driver, XFRMDriver: driver})
	observed, err := platform.ObserveXFRMLinks(t.Context(), desired, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Forwarding drift is handled by interface maintenance after adoption.
	presentState := observed.links[xfrmObservationKey(present)]
	presentState.InterfaceForwarding = false
	observed.links[xfrmObservationKey(present)] = presentState
	observed.links[xfrmObservationKey(absent)] = ipsec.XFRMLinkState{NamespaceExists: true}
	sas := []ipsec.SAState{{Name: present.TransportID}, {XFRMIfID: absent.XFRMIfID}}

	filtered, missing, missingDesired, err := platform.FilterSAsWithMissingXFRMLinks(t.Context(), desired, nil, sas, observed)
	if err != nil {
		t.Fatal(err)
	}
	if driver.batchCalls != 1 || driver.inspectCalls != 0 || driver.filterCalls != 0 {
		t.Fatalf("query calls: batch=%d, individual=%d, fallback filter=%d", driver.batchCalls, driver.inspectCalls, driver.filterCalls)
	}
	if len(filtered) != 1 || filtered[0].Name != present.TransportID || len(missing) != 1 ||
		missing[ipsec.LinkInstanceID(absent)].InterfaceName != absent.InterfaceName || len(missingDesired) != 0 {
		t.Fatalf("filtered SAs=%+v, missing=%+v, missing desired=%+v", filtered, missing, missingDesired)
	}
}

func TestXFRMReconcileRepairsMTUWithoutFilteringSA(t *testing.T) {
	spec := ipsec.TransportLinkSpec{
		OverlayID: "main", LinkID: "link-a", TransportID: "ipsec-a",
		InterfaceName: "phx1", NetNS: "photon", XFRMIfID: 1, InterfaceMTU: 1400,
	}
	inst := ipsec.NewLinkInstance(spec, ipsec.LinkStateUp, time.Unix(4000, 0))
	instances := map[string]ipsec.LinkInstance{inst.ID: inst}
	state := healthyObservedXFRMState(spec)
	state.MTU = 1500
	observed := &XFRMObservations{links: map[string]ipsec.XFRMLinkState{xfrmObservationKey(spec): state}}
	driver := &batchObservedIPsecDriver{}
	platform := mustNewLinuxDriver(t, LinuxDriverOptions{IPsecDriver: driver, XFRMDriver: driver})
	desired := []ipsec.TransportLinkSpec{spec}
	sas := []ipsec.SAState{{Name: spec.TransportID, XFRMIfID: spec.XFRMIfID, Established: true}}
	filtered, missing, missingDesired, err := platform.FilterSAsWithMissingXFRMLinks(t.Context(), desired, instances, sas, observed)
	if err != nil || len(filtered) != 1 || len(missing) != 0 || len(missingDesired) != 0 {
		t.Fatalf("sas = %+v, missing = %+v, missingDesired = %+v, err = %v", filtered, missing, missingDesired, err)
	}
	if err := platform.MaintainXFRMInterfaces(t.Context(), desired, instances, nil, nil, nil, observed); err != nil {
		t.Fatal(err)
	}
	if driver.observedEnsureCall != 1 || driver.inspectCalls != 0 || len(driver.Interfaces) != 0 {
		t.Fatalf("repair calls = %d, extra inspections = %d, full ensures = %v", driver.observedEnsureCall, driver.inspectCalls, driver.Interfaces)
	}
}

func TestXFRMReconcileReportsMissingDesiredDuringRotation(t *testing.T) {
	desired := ipsec.TransportLinkSpec{LinkID: "link-a", TransportID: "ipsec-a-r2", InterfaceName: "phx-new", XFRMIfID: 2}
	previous := desired
	previous.TransportID, previous.InterfaceName, previous.XFRMIfID = "ipsec-a", "phx-old", 1
	inst := ipsec.NewLinkInstance(previous, ipsec.LinkStateUp, time.Unix(4000, 0))
	observed := &XFRMObservations{links: map[string]ipsec.XFRMLinkState{
		xfrmObservationKey(desired):  {NamespaceExists: true},
		xfrmObservationKey(previous): healthyObservedXFRMState(previous),
	}}
	driver := &batchObservedIPsecDriver{}
	platformDriver := mustNewLinuxDriver(t, LinuxDriverOptions{IPsecDriver: driver, XFRMDriver: driver})
	sas := []ipsec.SAState{{Name: previous.TransportID, XFRMIfID: previous.XFRMIfID, Established: true}}
	filtered, missing, missingDesired, err := platformDriver.FilterSAsWithMissingXFRMLinks(t.Context(), []ipsec.TransportLinkSpec{desired}, map[string]ipsec.LinkInstance{inst.ID: inst}, sas, observed)
	if err != nil || len(filtered) != 1 || len(missing) != 0 || !missingDesired[inst.ID] || driver.inspectCalls != 0 {
		t.Fatalf("sas = %+v, missing = %+v, missing desired = %+v, inspect calls = %d, err = %v", filtered, missing, missingDesired, driver.inspectCalls, err)
	}
}

func TestXFRMObservationReportsRuntimeDerivationError(t *testing.T) {
	group := ipsec.LinkGroupSpec{
		ID: "main",
		TunnelAddressSpec: ipsec.TunnelAddressSpec{
			Mode:   ipsec.TunnelAddressDerivedPool,
			Family: ipsec.FamilyIPv6,
		},
	}
	spec := ipsec.TransportLinkSpec{
		LocalZone: "node-a.catofes.", PeerZone: "node-b.catofes.",
		OverlayID: group.ID, Provider: ipsec.ProviderStrongSwan,
		LinkID: "link-a", Generation: 2,
	}
	inst := ipsec.NewLinkInstance(spec, ipsec.LinkStateUp, time.Unix(4000, 0))
	inst.RemoteGeneration = 1
	inst.InterfaceName = "phx-old"
	inst.XFRMIfID = 42
	driver := &batchObservedIPsecDriver{}
	platformDriver := mustNewLinuxDriver(t, LinuxDriverOptions{IPsecDriver: driver, XFRMDriver: driver})

	observed, err := platformDriver.ObserveXFRMLinks(
		context.Background(), []ipsec.TransportLinkSpec{spec},
		map[string]ipsec.LinkInstance{inst.ID: inst}, []ipsec.LinkGroupSpec{group},
	)
	if err == nil {
		t.Fatal("ObserveXFRMLinks error = nil, want runtime derivation error")
	}
	if observed != nil || driver.batchCalls != 0 {
		t.Fatalf("observation = %v, batch calls = %d, want fail before platform inspection", observed, driver.batchCalls)
	}
}

func TestMaintainXFRMInterfacesSkipsMatchedLink(t *testing.T) {
	for _, action := range []string{ipsec.ReconcileActionNoop, ipsec.ReconcileActionAdopt} {
		t.Run(action, func(t *testing.T) {
			spec := ipsec.TransportLinkSpec{TransportID: "ipsec-main-ab", InterfaceName: "phx1", XFRMIfID: 42, NetNS: "photontesth2", LocalTunnelAddr: netip.MustParseAddr("fe80::1")}
			inst := ipsec.NewLinkInstance(spec, ipsec.LinkStateUp, time.Unix(4000, 0))
			driver := &observedXFRMDriver{}
			platformDriver := mustNewLinuxDriver(t, LinuxDriverOptions{IPsecDriver: driver, XFRMDriver: driver})
			reconcileAction := ipsec.ReconcileAction{Action: action, Instance: &inst}
			if action == ipsec.ReconcileActionAdopt {
				reconcileAction.Spec = &spec
			}
			if err := platformDriver.MaintainXFRMInterfaces(context.Background(), []ipsec.TransportLinkSpec{spec}, map[string]ipsec.LinkInstance{inst.ID: inst}, []ipsec.ReconcileAction{reconcileAction}, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			if len(driver.Interfaces) != 0 || len(driver.Addresses) != 0 {
				t.Fatalf("matched link caused redundant maintenance: interfaces=%v addresses=%v", driver.Interfaces, driver.Addresses)
			}
		})
	}
}

func TestMaintainExistingXFRMInterfacesUsesRuntimeAddressDuringRotate(t *testing.T) {
	group := ipsec.LinkGroupSpec{ID: "main"}
	base := ipsec.TransportLinkSpec{
		LocalZone: "node-a.catofes.",
		PeerZone:  "node-b.catofes.",
		OverlayID: "main",
		Provider:  ipsec.ProviderStrongSwan,
		LinkID:    "link-stable",
		NetNS:     "photontesth2",
	}
	desired, err := ipsec.RuntimeSpecForPortGeneration(base, group, 2)
	if err != nil {
		t.Fatalf("RuntimeSpecForPortGeneration(desired): %v", err)
	}
	oldRuntime, err := ipsec.RuntimeSpecForPortGeneration(base, group, 1)
	if err != nil {
		t.Fatalf("RuntimeSpecForPortGeneration(old): %v", err)
	}
	oldRuntime.InitiatorRole = ipsec.InitiatorRoleSecondaryStandby
	oldRuntime.ContactPoints = []ipsec.ContactPoint{{Address: "198.51.100.10", Generation: 82, NATTPort: 33566}}
	inst := ipsec.NewLinkInstance(oldRuntime, ipsec.LinkStateUp, time.Unix(4000, 0))
	inst.RotatePhase = ipsec.RotatePhaseDualRunning
	inst.StagedIKEName = desired.TransportID
	inst.StagedInterfaceName = desired.InterfaceName
	inst.StagedXFRMIfID = desired.XFRMIfID
	inst.StagedLocalTunnelAddr = desired.LocalTunnelAddr
	inst.StagedPeerTunnelAddr = desired.PeerTunnelAddr
	inst.LocalTunnelAddr = desired.LocalTunnelAddr
	inst.PeerTunnelAddr = desired.PeerTunnelAddr
	driver := &observedXFRMDriver{
		linkState: &ipsec.XFRMLinkState{
			NetNS:           ipsec.NetNSSpec{Kind: ipsec.NetNSName, Name: "photontesth2"}.Normalized(),
			NamespaceExists: true,
			InterfaceExists: true,
			FlagsKnown:      true,
			InterfaceUp:     false,
			Multicast:       true,
		},
	}
	platformDriver := mustNewLinuxDriver(t, LinuxDriverOptions{IPsecDriver: driver, XFRMDriver: driver})

	if err := platformDriver.MaintainXFRMInterfaces(context.Background(), []ipsec.TransportLinkSpec{desired}, map[string]ipsec.LinkInstance{inst.ID: inst}, []ipsec.ReconcileAction{{Action: ipsec.ReconcileActionNoop, Reason: "route_cutover_pending", Instance: &inst}}, []ipsec.LinkGroupSpec{group}, nil, nil); err != nil {
		t.Fatalf("maintainExistingXFRMInterfaces: %v", err)
	}
	if len(driver.Interfaces) != 1 || driver.Interfaces[0].InterfaceName != oldRuntime.InterfaceName {
		t.Fatalf("interfaces = %+v, want old runtime interface maintenance", driver.Interfaces)
	}
	wantAddress := oldRuntime.InterfaceName + "=" + netip.PrefixFrom(oldRuntime.LocalTunnelAddr, 64).String()
	if len(driver.Addresses) != 1 || driver.Addresses[0] != wantAddress {
		t.Fatalf("addresses = %+v, want old runtime address preserved", driver.Addresses)
	}
}

func TestMaintainExistingXFRMInterfacesSkipsLinkWithActiveAction(t *testing.T) {
	spec := ipsec.TransportLinkSpec{
		TransportID:     "ipsec-main-ab",
		InterfaceName:   "phx1",
		XFRMIfID:        42,
		NetNS:           "photontesth2",
		LocalTunnelAddr: netip.MustParseAddr("fd00::1"),
	}
	inst := ipsec.NewLinkInstance(spec, ipsec.LinkStateConnecting, time.Unix(4000, 0))
	driver := &observedXFRMDriver{}
	platformDriver := mustNewLinuxDriver(t, LinuxDriverOptions{IPsecDriver: driver, XFRMDriver: driver})

	if err := platformDriver.MaintainXFRMInterfaces(context.Background(), []ipsec.TransportLinkSpec{spec}, map[string]ipsec.LinkInstance{inst.ID: inst}, []ipsec.ReconcileAction{{Action: ipsec.ReconcileActionCreate, Spec: &spec}}, nil, nil, nil); err != nil {
		t.Fatalf("maintainExistingXFRMInterfaces: %v", err)
	}
	if len(driver.Interfaces) != 0 || len(driver.Addresses) != 0 {
		t.Fatalf("maintenance ran despite active action: interfaces=%+v addresses=%+v", driver.Interfaces, driver.Addresses)
	}
}
