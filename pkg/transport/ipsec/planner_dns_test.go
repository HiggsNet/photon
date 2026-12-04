package ipsec

import (
	"testing"
	"time"

	"github.com/HiggsNet/photon/pkg/core/zone"
)

func TestPendingDNSPreservesOnlyAuthenticatedAuthorizedLink(t *testing.T) {
	const local, peer zone.ZonePath = "a.catofes.", "b.catofes."
	now := time.Unix(1717171717, 0)
	group := LinkGroupSpec{ID: "ipsec-main", DefaultPathMode: PathModeFamilyRedundant}
	address := AddressAdvertisement{
		ID: "dns", Source: SourceManualDNS, Host: "peer.example.com",
		Family: FamilyIPv4, Reachability: ReachabilityPublic,
	}
	plan := func(ns *zone.NetworkState, opts LinkPlannerOptions) LinkPlan {
		t.Helper()
		result, err := PlanTransportLinks(t.Context(), ns, local, []LinkGroupSpec{group}, opts)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	ns := zone.NewNetworkState()
	addIPsecNode(t, ns, local, RoleOut, nil, now)
	addIPsecNode(t, ns, peer, RoleIn, []AddressAdvertisement{address}, now)
	initial := plan(ns, LinkPlannerOptions{Now: now, DNSResolver: staticDNSResolver{
		address.Host: dnsTestAddresses("198.51.100.2"),
	}})
	if len(initial.Desired) != 1 {
		t.Fatalf("valid plan had no link: %+v", initial)
	}
	spec := initial.Desired[0]
	sa := SAState{
		Name: spec.TransportID, XFRMIfID: spec.XFRMIfID, Established: true,
		LocalIdentity: string(local), RemoteIdentity: string(peer), RemoteEndpoint: "198.51.100.2:4500",
	}
	instance := NewLinkInstance(spec, LinkStateUp, now)

	for _, scenario := range []string{"restart", "running", "missing_sa", "wrong_identity", "expired_ports", "removed_host", "revoked"} {
		t.Run(scenario, func(t *testing.T) {
			ns := zone.NewNetworkState()
			addIPsecNode(t, ns, local, RoleOut, nil, now)
			addIPsecNode(t, ns, peer, RoleIn, []AddressAdvertisement{address}, now)
			opts := LinkPlannerOptions{Now: now, EstablishedSAs: []SAState{sa}, DNSResolver: &sequenceDNSResolver{
				results: []dnsLookupResult{{err: ErrDNSPending}},
			}}
			if scenario != "restart" {
				opts.ExistingInstances = map[string]LinkInstance{instance.ID: instance}
			}
			switch scenario {
			case "missing_sa":
				opts.EstablishedSAs = nil
			case "wrong_identity":
				opts.EstablishedSAs[0].RemoteIdentity = "c.catofes."
			case "expired_ports":
				opts.Now = now.Add(time.Hour + time.Second)
			case "removed_host":
				replacement := address
				replacement.Host = "new.example.com"
				addIPsecNode(t, ns, peer, RoleIn, []AddressAdvertisement{replacement}, now)
			}
			pending := plan(ns, opts)
			result := ReconcileLinkInstances(ReconcileInputs{
				Desired: pending.Desired, SAs: opts.EstablishedSAs, Now: opts.Now, Instances: opts.ExistingInstances,
				Revoked: map[zone.ZonePath]bool{peer: scenario == "revoked"},
			})
			wantAction := ReconcileActionTeardown
			if scenario == "restart" || scenario == "running" {
				wantAction = ReconcileActionAdopt
			}
			if len(result.Actions) != 1 || result.Actions[0].Action != wantAction {
				t.Fatalf("actions = %+v, want %q", result.Actions, wantAction)
			}
			if wantAction == ReconcileActionAdopt && result.Instances[instance.ID].ActualState != LinkStateUp {
				t.Fatalf("authenticated link was not kept up: %+v", result.Instances)
			}
		})
	}
}
