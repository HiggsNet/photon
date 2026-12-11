package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/HiggsNet/photon/internal/photonlinux"
	"github.com/HiggsNet/photon/pkg/core/zone"
	"github.com/HiggsNet/photon/pkg/firewall"
	"github.com/HiggsNet/photon/pkg/routing/bird"
	"github.com/HiggsNet/photon/pkg/transport/ipsec"
)

func TestRetireExpiredIPsecAfterRestart(t *testing.T) {
	verified, checkpoint, runtime, stateConfig := buildTestRoutingOwners(t)
	expiry := time.Unix(4000, 0)
	now := expiry.Add(153 * time.Second)
	peer := zone.ZonePath("node-b.catofes.")
	previous := ipsec.PortSelection{Generation: 116, IKE: ipsec.PortBinding{Advertised: 33535}, NATT: ipsec.PortBinding{Advertised: 33536}, ValidUntil: expiry.Unix()}
	current := ipsec.PortSelection{Generation: 117, IKE: ipsec.PortBinding{Advertised: 33537}, NATT: ipsec.PortBinding{Advertised: 33538}}
	portRecord := func(current *ipsec.PortSelection, previous ...ipsec.PortSelection) *zone.Record {
		return unsignedIPsecRecord(t, peer, ipsec.RecordKeyPorts, ipsec.RecordTypePorts, ipsec.PortRecord{
			Version: 1, Mode: ipsec.PortModeFixed, Current: current, Previous: previous,
		})
	}
	peerState := verified.Network.Zones[peer]
	peerState.Records[ipsec.RecordKeyPorts] = portRecord(&current, previous)
	cfg := defaultAppConfig()
	cfg.DataDir = t.TempDir()
	group := testIPsecLinkGroup().Normalized()
	cfg.Netns.Names = map[string]ipsec.NetNSSpec{group.NetNS.Name: group.NetNS}
	cfg.IPsec.LinkGroups = []ipsec.LinkGroupSpec{group}
	cfg.Firewall.Instances = []firewall.FirewallInstanceSpec{{
		ID: "mesh", NetNS: group.NetNS.Name, Enabled: true, Mode: firewall.ModeManaged, Backend: firewall.BackendNFT,
	}}
	var err error
	cfg.Routing, err = photonlinux.ParseRoutingConfig([]photonlinux.RoutingInstanceYAML{
		{ID: "mesh", NetNS: group.NetNS.Name, Enabled: boolPtr(true), Mode: ipsec.RoutingModeManaged},
	}, cfg.Netns, cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	service := newTestDaemonFromOwners(&testApp{Config: cfg, Clock: func() time.Time { return now }}, verified, checkpoint, runtime, stateConfig, time.Second)
	defer service.Close()

	var desired, oldSpecs []ipsec.TransportLinkSpec
	var sas []ipsec.SAState
	observed := &photonlinux.XFRMObservations{}
	for _, family := range []string{ipsec.FamilyIPv4, ipsec.FamilyIPv6} {
		path := "family:" + family
		base := ipsec.TransportLinkSpec{
			LocalZone: verified.ManagedZone, PeerZone: peer, OverlayID: group.ID, NetNS: group.NetNS.Name, PathKey: path,
			LinkID:   ipsec.StableLinkID(verified.ManagedZone, peer, group.ID, path),
			Provider: ipsec.ProviderStrongSwan, InitiatorRole: ipsec.InitiatorRolePrimary,
		}
		next, err := ipsec.RuntimeSpecForPortGeneration(base, group, 117)
		if err != nil {
			t.Fatal(err)
		}
		old, err := ipsec.RuntimeSpecForPortGeneration(base, group, 116)
		if err != nil {
			t.Fatal(err)
		}
		desired, oldSpecs = append(desired, next), append(oldSpecs, old)
		for _, spec := range []ipsec.TransportLinkSpec{next, old} {
			sa := ipsec.SAState{
				Name: spec.TransportID, ChildSA: ipsec.ChildSAName(spec), XFRMIfID: spec.XFRMIfID,
				LocalIdentity: string(verified.ManagedZone), RemoteIdentity: string(peer), Established: true,
			}
			sas = append(sas, sa)
			link := healthyObservedXFRMState(spec)
			link.InterfaceName, link.XFRMIfID = spec.InterfaceName, spec.XFRMIfID
			observed.Interfaces = append(observed.Interfaces, link)
		}
	}
	instances := map[string]ipsec.LinkInstance{}
	groups := map[string]ipsec.LinkGroupSpec{group.ID: group}
	if err := service.recoverExpiredIPsecRuntimes(verified, desired, groups, instances, nil, sas, observed, expiry.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(service.retiringIPsec) != 0 {
		t.Fatal("unexpired generation was retired")
	}
	// A later record may have pruned the expired entry while the interface survived.
	peerState.RecordHistory[ipsec.RecordKeyPorts] = []*zone.Record{peerState.Records[ipsec.RecordKeyPorts]}
	peerState.Records[ipsec.RecordKeyPorts] = portRecord(&current)
	// The old IPv6 runtime still needs cleanup if its replacement fails to plan.
	if err := service.recoverExpiredIPsecRuntimes(verified, desired[:1], groups, instances, nil, sas, observed, now); err != nil {
		t.Fatal(err)
	}
	for _, spec := range desired {
		inst, ok, err := ipsec.RecoverObservedLinkInstance(spec, group, ipsecPortGenerations(verified, peer, now), nil, sas, observed.Interfaces, now)
		if err != nil || !ok || inst.RemoteGeneration != 117 || inst.StagedGeneration != 0 {
			t.Fatalf("active recovery: %+v, found=%v, err=%v", inst, ok, err)
		}
		instances[inst.ID] = inst
	}
	service.publishIPsecObservation(now.Unix(), instances, desired, sas, nil, nil, nil)
	if len(service.retiringIPsec) != 2 {
		t.Fatalf("retired generations: %+v", service.retiringIPsec)
	}

	process := &fakeBirdProcessManager{running: true}
	birdClient := &fakeBirdClient{}
	ipsecDriver := &retirementTestDriver{}
	firewallDriver := &retirementTestFirewall{err: errors.New("firewall unavailable")}
	kernelRoutes := "[]"
	installTestLinuxDrivers(service, testLinuxDrivers{
		ipsec: ipsecDriver, xfrm: ipsecDriver, firewall: firewallDriver, birdProcess: process,
		birdClientFactory: func(string, time.Duration) photonlinux.BirdClient { return birdClient },
		kernelRouteRunner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name != "ip" || !strings.HasSuffix(strings.Join(args, " "), "route show table all") {
				t.Fatalf("unexpected kernel command: %s %v", name, args)
			}
			return []byte(kernelRoutes), nil
		},
	})
	if err := service.reconcileFirewall(t.Context()); err == nil {
		t.Fatal("firewall failure was lost")
	}
	if got := service.retiringIPsecInterfaces(group.NetNS.Name, true); len(got) != 0 {
		t.Fatalf("withdrawing without applied replacement policy: %v", got)
	}
	firewallDriver.err = nil
	if err := service.reconcileFirewall(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(firewallDriver.desired.RetiringInterfaces) != 2 {
		t.Fatal("firewall would forget both retiring interfaces")
	}
	if err := service.reapRetiringIPsecRuntimes(t.Context()); err != nil || len(ipsecDriver.Terminated) != 0 {
		t.Fatalf("retired before BIRD exclusion: %v, %v", err, ipsecDriver.Terminated)
	}
	if err := service.reconcileRouting(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, old := range oldSpecs {
		if !strings.Contains(process.checkedConfig, fmt.Sprintf("-%q", old.InterfaceName)) {
			t.Fatalf("running BIRD config did not exclude %s", old.InterfaceName)
		}
	}
	kernelRoutes = fmt.Sprintf(`[{"protocol":"bird","nexthops":[{"dev":%q},{"dev":%q}]}]`, desired[0].InterfaceName, oldSpecs[0].InterfaceName)
	birdClient.status = &bird.BirdObservation{Neighbors: []bird.BirdNeighbor{{Interface: oldSpecs[1].InterfaceName}}}
	if err := service.reapRetiringIPsecRuntimes(t.Context()); err != nil || len(ipsecDriver.Terminated) != 0 {
		t.Fatalf("retired before Babel and kernel converged: %v, %v", err, ipsecDriver.Terminated)
	}
	kernelRoutes = "[]"
	birdClient.status = nil
	ipsecDriver.deleteErr = errors.New("XFRM deletion failed")
	if err := service.reapRetiringIPsecRuntimes(t.Context()); err == nil || len(service.retiringIPsec) != 2 {
		t.Fatalf("failed XFRM teardown did not stay pending: %v", err)
	}
	ipsecDriver.deleteErr = nil
	if err := service.reapRetiringIPsecRuntimes(t.Context()); err != nil || len(service.retiringIPsec) != 0 {
		t.Fatalf("retirement retry did not finish: %v", err)
	}
	for _, old := range oldSpecs {
		if !slices.Contains(ipsecDriver.Terminated, old.TransportID) || !slices.Contains(ipsecDriver.Unloaded, old.TransportID) ||
			!slices.Contains(ipsecDriver.deleted, old.InterfaceName) {
			t.Fatalf("retiring runtime was not cleaned: %s", old.TransportID)
		}
	}
	if err := service.reconcileFirewall(t.Context()); err != nil || len(firewallDriver.desired.RetiringInterfaces) != 0 {
		t.Fatalf("obsolete firewall admissions remained: %v", err)
	}
}

type retirementTestDriver struct {
	ipsec.DryRunDriver
	deleteErr error
	deleted   []string
}

func (d *retirementTestDriver) DeleteOwnedInterface(_ context.Context, _ ipsec.NetNSSpec, name string, _ uint32) error {
	if d.deleteErr != nil {
		return d.deleteErr
	}
	d.deleted = append(d.deleted, name)
	return nil
}

type retirementTestFirewall struct {
	desired *firewall.FirewallDesiredState
	err     error
}

func (f *retirementTestFirewall) Preflight(context.Context, firewall.FirewallInstanceSpec) (firewall.FirewallPreflight, error) {
	return firewall.FirewallPreflight{Backend: firewall.BackendNFT, NFTNetlink: "ok"}, nil
}

func (f *retirementTestFirewall) Apply(_ context.Context, desired *firewall.FirewallDesiredState) (firewall.FirewallApplyResult, error) {
	f.desired = desired
	return firewall.FirewallApplyResult{}, f.err
}
