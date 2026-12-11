package firewall

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestNFTKeepsOnlyExistingRetirementAdmission(t *testing.T) {
	const installed = `{"nftables":[{"rule":{"comment":"upstream to xfrm mesh authorized","expr":[
		{"match":{"left":{"meta":{"key":"iifname"}},"op":"==","right":"phv2host"}},
		{"match":{"left":{"meta":{"key":"oifname"}},"op":"in","right":{"set":["phxold6","phxnew"]}}},
		{"accept":null}
	]}}]}`
	driver := &NFTDriver{Command: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") != "-j list chain inet photon_mesh photon_mesh_forward" {
			t.Fatalf("unexpected observation: %v", args)
		}
		return []byte(installed), nil
	}}
	desired := &FirewallDesiredState{
		Instance:           FirewallInstanceSpec{NetNS: "mesh"},
		RetiringInterfaces: []string{"phxold4", "phxold6"},
		ForwardRules: []Rule{
			{Action: ActionAccept, IfaceIn: "phv2host", IfaceOut: "phx*", IfacesOut: []string{"phxnew"}, Comment: "upstream to xfrm mesh authorized"},
		},
	}
	observed := FirewallObservedState{Objects: []FirewallObjectRef{{Kind: "chain", Family: "inet", Name: "photon_mesh_forward"}}}
	got, err := driver.preserveRetiringForwarding(t.Context(), desired, observed)
	if err != nil || len(got.ForwardRules) != 1 || !slices.Equal(got.ForwardRules[0].IfacesOut, []string{"phxnew", "phxold6"}) {
		t.Fatalf("retiring admission: %+v, err=%v", got, err)
	}
	desired.ForwardRules[0].IfacesOut = []string{"phx*"}
	got, err = driver.preserveRetiringForwarding(t.Context(), desired, FirewallObservedState{})
	if err != nil || len(got.ForwardRules) != 0 {
		t.Fatalf("wildcard readmitted a retiring interface without an existing admission: %+v, err=%v", got, err)
	}
}
