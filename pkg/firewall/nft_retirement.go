package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

type nftForwardSelectors struct {
	in, out []string
}

// Keep a retiring interface in the specific managed rules that already
// admitted it. Prefixes and rule order still come from current policy.
func (d *NFTDriver) preserveRetiringForwarding(ctx context.Context, desired *FirewallDesiredState, observed FirewallObservedState) (*FirewallDesiredState, error) {
	prefix := desired.Instance.OwnerPrefix
	if prefix == "" {
		prefix = "photon"
	}
	table := prefix + "_" + desired.Instance.NetNS
	chain := table + "_forward"
	previous := map[string]nftForwardSelectors{}
	if slices.Contains(observed.Objects, FirewallObjectRef{Kind: "chain", Family: "inet", Name: chain}) {
		output, err := d.run(ctx, "-j", "list", "chain", "inet", table, chain)
		if err != nil {
			return nil, fmt.Errorf("observe forwarding admission in %s: %w", chain, err)
		}
		previous, err = parseNFTForwardSelectors(output)
		if err != nil {
			return nil, fmt.Errorf("parse forwarding admission in %s: %w", chain, err)
		}
	}
	policy := *desired
	policy.ForwardRules = nil
	xfrmPattern := strings.TrimSpace(desired.Instance.XFRMTunnelPattern)
	if xfrmPattern == "" {
		xfrmPattern = "phx*"
	}
	for index, rule := range desired.ForwardRules {
		if rule.Action == ActionAccept {
			old := previous[rule.Comment]
			if rule.IfaceIn == xfrmPattern {
				rule.IfacesIn = retainedNFTInterfaces(rule.IfacesIn, old.in, desired.RetiringInterfaces, xfrmPattern)
				if len(rule.IfacesIn) == 0 {
					policy.skipForwardRule(index, desired.HookPositions)
					continue
				}
			}
			if rule.IfaceOut == xfrmPattern {
				rule.IfacesOut = retainedNFTInterfaces(rule.IfacesOut, old.out, desired.RetiringInterfaces, xfrmPattern)
				if len(rule.IfacesOut) == 0 {
					policy.skipForwardRule(index, desired.HookPositions)
					continue
				}
			}
		}
		policy.ForwardRules = append(policy.ForwardRules, rule)
	}
	return &policy, nil
}

func (d *FirewallDesiredState) skipForwardRule(index int, original InlineHookPositions) {
	if index < original.PreForward {
		d.HookPositions.PreForward--
	}
	if index < original.PostForward {
		d.HookPositions.PostForward--
	}
}

func retainedNFTInterfaces(live, previous, retiring []string, fallback string) []string {
	var out []string
	for _, name := range live {
		if name != fallback {
			out = append(out, name)
		}
	}
	for _, name := range retiring {
		if slices.Contains(previous, name) ||
			(strings.HasSuffix(fallback, "*") && slices.Contains(previous, fallback) && strings.HasPrefix(name, strings.TrimSuffix(fallback, "*"))) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func parseNFTForwardSelectors(output []byte) (map[string]nftForwardSelectors, error) {
	type expression struct {
		Accept json.RawMessage
		Match  *struct {
			Op    string
			Left  struct{ Meta struct{ Key string } }
			Right json.RawMessage
		}
	}
	var response struct {
		Entries []struct {
			Rule *struct {
				Comment string
				Expr    []expression
			}
		} `json:"nftables"`
	}
	if err := json.Unmarshal(output, &response); err != nil {
		return nil, err
	}
	selectors := make(map[string]nftForwardSelectors)
	for _, entry := range response.Entries {
		rule := entry.Rule
		if rule == nil || rule.Comment == "" || !slices.ContainsFunc(rule.Expr, func(expr expression) bool {
			return expr.Accept != nil
		}) {
			continue
		}
		var observed nftForwardSelectors
		for _, expr := range rule.Expr {
			match := expr.Match
			if match == nil || match.Op != "==" && match.Op != "in" {
				continue
			}
			switch match.Left.Meta.Key {
			case "iifname":
				observed.in = nftInterfaceNames(match.Right)
			case "oifname":
				observed.out = nftInterfaceNames(match.Right)
			}
		}
		selectors[rule.Comment] = observed
	}
	return selectors, nil
}

func nftInterfaceNames(value json.RawMessage) []string {
	var name string
	if json.Unmarshal(value, &name) == nil {
		return []string{name}
	}
	var list struct{ Set []string }
	if json.Unmarshal(value, &list) == nil {
		return list.Set
	}
	return nil
}
