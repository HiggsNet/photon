package main

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/HiggsNet/photon/pkg/core/zone"
	"github.com/HiggsNet/photon/pkg/transport/ipsec"
)

func TestUndesiredIPsecRecoveryRequiresOwnedRuntime(t *testing.T) {
	for _, scenario := range []string{"sa", "connection", "rotating", "unrevoked", "excluded_family", "kept_family", "wrong_name", "wrong_identity", "wrong_ifid", "wrong_namespace", "missing_interface"} {
		t.Run(scenario, func(t *testing.T) {
			verified, _, _, _ := buildTestRoutingOwners(t)
			now := time.Unix(8000, 0)
			peer := zone.ZonePath("node-b.catofes.")
			delegation := verified.Network.Zones["catofes."].Delegations[peer]
			policyCase := scenario == "excluded_family" || scenario == "kept_family"
			if scenario != "unrevoked" && !policyCase {
				verified.Network.Zones["catofes."].Revocations[peer] = &zone.DelegationRevocation{ChildZone: peer, ParentZone: "catofes.", RevokedAuthorityEpoch: delegation.AuthorityEpoch, RevokedAuthorityHash: delegation.AuthorityHash, RevokedAt: now.Add(-time.Second).Unix()}
			}
			value, err := json.Marshal(ipsec.PortRecord{Version: 1, Mode: ipsec.PortModeFixed, Current: &ipsec.PortSelection{Generation: 9, IKE: ipsec.PortBinding{Advertised: 500}, NATT: ipsec.PortBinding{Advertised: 4500}}, Previous: []ipsec.PortSelection{{Generation: 7, IKE: ipsec.PortBinding{Advertised: 500}, NATT: ipsec.PortBinding{Advertised: 4500}, ValidUntil: now.Add(-time.Hour).Unix()}}})
			if err != nil {
				t.Fatal(err)
			}
			verified.Network.Zones[peer].Records[ipsec.RecordKeyPorts] = &zone.Record{Zone: peer, Key: ipsec.RecordKeyPorts, Type: ipsec.RecordTypePorts, Value: value}
			group := testIPsecLinkGroup().Normalized()
			pathKey := "family:" + ipsec.FamilyIPv4
			var policyExcludedLinks map[zone.ZonePath]map[string]bool
			if policyCase {
				excludedPath := "family:" + ipsec.FamilyIPv6
				policyExcludedLinks = map[zone.ZonePath]map[string]bool{peer: {ipsec.StableLinkID(verified.ManagedZone, peer, group.ID, excludedPath): true}}
				if scenario == "excluded_family" {
					pathKey = excludedPath
				}
			}
			base := ipsec.TransportLinkSpec{LocalZone: verified.ManagedZone, PeerZone: peer, OverlayID: group.ID, Provider: group.Provider, PathKey: pathKey, LinkID: ipsec.StableLinkID(verified.ManagedZone, peer, group.ID, pathKey)}
			var sas []ipsec.SAState
			var connections []ipsec.ConnectionState
			var links []ipsec.XFRMLinkState
			generations := []uint64{9}
			if scenario == "rotating" {
				generations = append(generations, 7)
			}
			for _, generation := range generations {
				spec, err := ipsec.RuntimeSpecForPortGeneration(base, group, generation)
				if err != nil {
					t.Fatal(err)
				}
				sa := ipsec.SAState{Name: spec.TransportID, ChildSA: ipsec.ChildSAName(spec), XFRMIfID: spec.XFRMIfID, LocalIdentity: string(verified.ManagedZone), RemoteIdentity: string(peer), Established: true, RemoteEndpoint: "192.0.2.2:4500"}
				link := ipsec.XFRMLinkState{NetNS: group.NetNS, InterfaceName: spec.InterfaceName, XFRMIfID: spec.XFRMIfID, NamespaceExists: true, InterfaceExists: true}
				if spec.LocalTunnelAddr.IsValid() {
					link.Addresses = []netip.Prefix{netip.PrefixFrom(spec.LocalTunnelAddr, spec.LocalTunnelAddr.BitLen())}
				}
				switch scenario {
				case "wrong_name":
					sa.Name = "foreign"
				case "wrong_identity":
					sa.LocalIdentity = "other.catofes."
				case "wrong_ifid":
					sa.XFRMIfID++
				case "wrong_namespace":
					link.NetNS = ipsec.NetNSSpec{Kind: ipsec.NetNSName, Name: "foreign"}
				case "missing_interface":
					link.InterfaceExists = false
				}
				if scenario == "connection" || policyCase {
					connections = append(connections, ipsec.ConnectionState{Name: spec.TransportID, LocalIdentity: string(verified.ManagedZone), RemoteIdentity: string(peer)})
				} else {
					sas = append(sas, sa)
				}
				links = append(links, link)
			}
			instances := make(map[string]ipsec.LinkInstance)
			if err := recoverUndesiredIPsecInstances(verified, []ipsec.LinkGroupSpec{group}, connections, sas, links, instances, now, policyExcludedLinks); err != nil {
				t.Fatal(err)
			}
			want := scenario == "sa" || scenario == "connection" || scenario == "rotating" || scenario == "excluded_family"
			instance, found := instances[base.LinkID]
			if found != want {
				t.Fatalf("recovered=%v, want=%v: %+v", found, want, instances)
			}
			if found {
				if err := instance.Owner.Validate(instance); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "excluded_family" {
				result := ipsec.ReconcileLinkInstances(ipsec.ReconcileInputs{Instances: instances, Now: now})
				if len(result.Actions) != 1 || result.Actions[0].Action != ipsec.ReconcileActionTeardown ||
					result.Actions[0].InstanceID() != base.LinkID {
					t.Fatalf("expected only the excluded path to be removed: %+v", result.Actions)
				}
			}
			if scenario == "rotating" && (instance.IKEName == "" || instance.StagedIKEName == "" || instance.IKEName == instance.StagedIKEName) {
				t.Fatal("cleanup lost one of the observed generations")
			}
		})
	}
}
