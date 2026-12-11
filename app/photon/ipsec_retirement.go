package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/HiggsNet/photon/internal/photonlinux"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
	"github.com/HiggsNet/photon/pkg/routing/bird"
	"github.com/HiggsNet/photon/pkg/transport/ipsec"
)

// An expired generation can own live resources. Keep it outside the active
// link set so recovery cannot restart it, select it for probes, or dial it.
type retiringIPsecRuntime struct {
	spec     ipsec.TransportLinkSpec
	netns    ipsec.NetNSSpec
	withdraw bool // replacement interface policy has been applied
	routed   bool // the routing reconcile has applied the exclusion
}

func (d *Daemon) recoverExpiredIPsecRuntimes(verified *corestate.VerifiedState, desired []ipsec.TransportLinkSpec, groups map[string]ipsec.LinkGroupSpec, instances map[string]ipsec.LinkInstance, connections []ipsec.ConnectionState, sas []ipsec.SAState, observed *photonlinux.XFRMObservations, now time.Time) error {
	managedFirewall := make(map[string]bool)
	for _, fw := range d.Config.Firewall.ManagedInstances() {
		if !fw.IsHost {
			managedFirewall[d.Config.Netns.RuntimeTarget(fw.NetNS)] = true
		}
	}
	generations := make(map[zone.ZonePath]ipsecPortRecovery)
	portHistory := func(owner zone.ZonePath) ipsecPortRecovery {
		if _, ok := generations[owner]; !ok {
			generations[owner] = ipsecPortRecoveryGenerations(verified.Network.Zones[owner], now)
		}
		return generations[owner]
	}
	for _, spec := range retirementCandidates(verified, desired, groups, connections, sas, now) {
		// The advertisement owner depends on the planned role, not the
		// initiator of the most recent IKE rekey.
		owner := verified.ManagedZone
		if ipsec.IsActiveInitiatorRole(spec.InitiatorRole) {
			owner = spec.PeerZone
		}
		if _, ok := d.retiringIPsec[spec.TransportID]; ok {
			delete(d.retiringIPsec, spec.TransportID)
			d.routingDirty, d.firewallDirty = true, true
		}
		group := groups[spec.OverlayID]
		id := ipsec.LinkInstanceID(spec)
		instance := instances[id]
		retired := portHistory(owner).retired
		if spec.TransportID == "" {
			// Without a planned path the original advertisement owner is
			// ambiguous. Use either history, but protect both live port lists.
			local, remote := portHistory(verified.ManagedZone), portHistory(spec.PeerZone)
			retired = append(slices.Clone(local.retired), remote.retired...)
			retired = slices.DeleteFunc(retired, func(generation uint64) bool {
				return local.active[generation] || remote.active[generation]
			})
		}
		for _, generation := range retired {
			candidate, err := ipsec.RuntimeSpecForPortGeneration(spec, group, generation)
			if err != nil {
				return fmt.Errorf("derive retired IPsec runtime: %w", err)
			}
			if candidate.TransportID == spec.TransportID {
				continue
			}
			if _, tracked := d.retiringIPsec[candidate.TransportID]; !tracked {
				if !observedRetiredIPsecRuntime(candidate, group.NetNS, connections, sas, observed) {
					continue
				}
				if d.retiringIPsec == nil {
					d.retiringIPsec = make(map[string]retiringIPsecRuntime)
				}
				d.retiringIPsec[candidate.TransportID] = retiringIPsecRuntime{
					spec: candidate, netns: group.NetNS, withdraw: !managedFirewall[photonlinux.NetNSTarget(group.NetNS)],
				}
				d.firewallDirty, d.routingDirty = true, true
				d.logInfo("ipsec", "retire_expired_runtime", map[string]any{
					"peer": candidate.PeerZone, "port_generation": candidate.Generation, "interface": candidate.InterfaceName,
				})
			}
			if instance.IKEName == candidate.TransportID || instance.StagedIKEName == candidate.TransportID {
				// Reconstruct any usable generation through normal adoption.
				delete(instances, id)
			}
		}
	}
	return nil
}

// A missing replacement plan (for example pending DNS) does not make an old
// observed IKE runtime disappear. Derive its possible path keys from configured
// groups and observed local/peer identities, then require the runtime ID match.
func retirementCandidates(verified *corestate.VerifiedState, desired []ipsec.TransportLinkSpec, groups map[string]ipsec.LinkGroupSpec, connections []ipsec.ConnectionState, sas []ipsec.SAState, now time.Time) []ipsec.TransportLinkSpec {
	seen := make(map[string]bool, len(desired))
	for _, spec := range desired {
		seen[ipsec.LinkInstanceID(spec)] = true
	}
	peers := make(map[zone.ZonePath]bool)
	addPeer := func(local, remote string) {
		peer := zone.ZonePath(remote)
		if local == string(verified.ManagedZone) && verified.Network.Zones[peer] != nil && !verified.Network.IsZoneRevoked(peer, now) {
			peers[peer] = true
		}
	}
	for _, conn := range connections {
		addPeer(conn.LocalIdentity, conn.RemoteIdentity)
	}
	for _, sa := range sas {
		addPeer(sa.LocalIdentity, sa.RemoteIdentity)
	}
	candidates := slices.Clone(desired)
	for peer := range peers {
		for _, group := range groups {
			for _, path := range []string{ipsec.DefaultPathKey, "family:" + ipsec.FamilyIPv4, "family:" + ipsec.FamilyIPv6} {
				id := ipsec.StableLinkID(verified.ManagedZone, peer, group.ID, path)
				if !seen[id] {
					candidates = append(candidates, ipsec.TransportLinkSpec{
						LocalZone: verified.ManagedZone, PeerZone: peer, OverlayID: group.ID, Provider: group.Provider, LinkID: id, PathKey: path,
					})
				}
			}
		}
	}
	return candidates
}

type ipsecPortRecovery struct {
	active  map[uint64]bool
	retired []uint64
}

// Verified record history supplies ownership hints after older previous entries
// have been pruned. Current and unexpired previous advertisements still belong
// to the ordinary reconciler.
func ipsecPortRecoveryGenerations(state *zone.ZoneState, now time.Time) ipsecPortRecovery {
	if state == nil || state.Records[ipsec.RecordKeyPorts] == nil {
		return ipsecPortRecovery{}
	}
	current, err := ipsec.ParsePortRecord(state.Records[ipsec.RecordKeyPorts])
	if err != nil || current.Current == nil {
		return ipsecPortRecovery{}
	}
	active := map[uint64]bool{current.Current.Generation: true}
	for _, port := range ipsec.PortAdvertisements(current, now) {
		active[port.Generation] = true
	}
	var retired []uint64
	add := func(port ipsec.PortSelection) {
		if port.Generation < current.Current.Generation && !active[port.Generation] {
			retired = append(retired, port.Generation)
		}
	}
	for _, port := range current.Previous {
		add(port)
	}
	for _, entry := range state.RecordHistory[ipsec.RecordKeyPorts] {
		if ports, err := ipsec.ParsePortRecord(entry); err == nil {
			if ports.Current != nil {
				add(*ports.Current)
			}
			for _, port := range ports.Previous {
				add(port)
			}
		}
	}
	slices.Sort(retired)
	return ipsecPortRecovery{active: active, retired: slices.Compact(retired)}
}

func observedRetiredIPsecRuntime(spec ipsec.TransportLinkSpec, netns ipsec.NetNSSpec, connections []ipsec.ConnectionState, sas []ipsec.SAState, observed *photonlinux.XFRMObservations) bool {
	for _, conn := range connections {
		if conn.Name == spec.TransportID && conn.LocalIdentity == string(spec.LocalZone) && conn.RemoteIdentity == string(spec.PeerZone) {
			return true
		}
	}
	for _, sa := range sas {
		if sa.Name == spec.TransportID && sa.LocalIdentity == string(spec.LocalZone) && sa.RemoteIdentity == string(spec.PeerZone) &&
			(sa.XFRMIfID == 0 || sa.XFRMIfID == spec.XFRMIfID) {
			return true
		}
	}
	if observed != nil {
		for _, link := range observed.Interfaces {
			if link.InterfaceExists && link.InterfaceName == spec.InterfaceName && link.XFRMIfID == spec.XFRMIfID &&
				photonlinux.NetNSTarget(link.NetNS) == photonlinux.NetNSTarget(netns) {
				return true
			}
		}
	}
	return false
}

func (d *Daemon) retiringIPsecInterfaces(netns string, withdrawOnly bool) []string {
	var names []string
	for _, runtime := range d.retiringIPsec {
		if photonlinux.NetNSTarget(runtime.netns) == netns && (!withdrawOnly || runtime.withdraw) {
			names = append(names, runtime.spec.InterfaceName)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func (d *Daemon) markRetirementFirewallReady(netns string) {
	for id, runtime := range d.retiringIPsec {
		if photonlinux.NetNSTarget(runtime.netns) == netns && !runtime.withdraw {
			runtime.withdraw = true
			d.retiringIPsec[id] = runtime
			d.routingDirty = true
			d.ipsecDirty = true
		}
	}
}

func (d *Daemon) markRetirementRoutingReady(netns string, observed bool) {
	for id, runtime := range d.retiringIPsec {
		if photonlinux.NetNSTarget(runtime.netns) == netns && runtime.withdraw && runtime.routed != observed {
			runtime.routed = observed
			d.retiringIPsec[id] = runtime
			d.ipsecDirty = true
		}
	}
}

func (d *Daemon) reapRetiringIPsecRuntimes(ctx context.Context) error {
	type routes struct {
		blocked map[string]bool
		err     error
	}
	checked := make(map[string]routes)
	var firstErr error
	for id, runtime := range d.retiringIPsec {
		netns := photonlinux.NetNSTarget(runtime.netns)
		if !runtime.withdraw || (d.retirementBirdSocket(netns) != "" && !runtime.routed) {
			continue
		}
		result, ok := checked[netns]
		if !ok {
			result.blocked, result.err = d.retirementRouteInterfaces(ctx, runtime.netns, netns)
			checked[netns] = result
		}
		if result.err != nil {
			if firstErr == nil {
				firstErr = result.err
			}
			continue
		}
		if result.blocked[runtime.spec.InterfaceName] {
			continue
		}
		if err := d.linuxDriver.RetireIPsecRuntime(ctx, runtime.spec, runtime.netns); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("retire %s: %w", runtime.spec.TransportID, err)
			}
			continue
		}
		delete(d.retiringIPsec, id)
		d.firewallDirty, d.routingDirty = true, true
		d.logInfo("ipsec", "retired_expired_runtime", map[string]any{
			"peer": runtime.spec.PeerZone, "port_generation": runtime.spec.Generation, "interface": runtime.spec.InterfaceName,
		})
	}
	return firstErr
}

func (d *Daemon) retirementBirdSocket(netns string) string {
	for _, inst := range d.Config.Routing.EnabledInstances() {
		if inst.Bird.NetNSName == netns {
			return inst.Bird.ControlSocketPath
		}
	}
	return ""
}

func (d *Daemon) retirementRouteInterfaces(ctx context.Context, netns ipsec.NetNSSpec, name string) (map[string]bool, error) {
	blocked, err := d.linuxDriver.KernelForwardingInterfaces(ctx, netns)
	if err != nil {
		return nil, fmt.Errorf("check retiring IPsec kernel routes in %s: %w", name, err)
	}
	if socket := d.retirementBirdSocket(name); socket != "" {
		obs, err := d.linuxDriver.ObserveBird(ctx, socket, bird.InternalRouteTableNames(name)...)
		if err != nil {
			return nil, fmt.Errorf("check retiring IPsec Babel routes in %s: %w", name, err)
		}
		for _, route := range obs.Routes {
			if route.Selected {
				blocked[route.Iface] = true
			}
		}
		for _, neighbor := range obs.Neighbors {
			blocked[neighbor.Interface] = true
		}
		interfaces, err := d.linuxDriver.RawBird(ctx, socket, "show babel interfaces")
		if err != nil {
			return nil, fmt.Errorf("check retiring IPsec Babel interfaces in %s: %w", name, err)
		}
		for line := range strings.SplitSeq(interfaces, "\n") {
			if fields := strings.Fields(line); len(fields) > 0 {
				blocked[fields[0]] = true
			}
		}
	}
	return blocked, nil
}
