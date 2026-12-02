package photonwindows

import (
	"context"
	"crypto/ed25519"
	"net/netip"
	"slices"
	"time"

	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
	photoncrypto "github.com/HiggsNet/photon/pkg/crypto"
	"github.com/HiggsNet/photon/pkg/transport/ipsec"
)

// GatewayCandidate is an offline transport diagnosis, never a route or SA grant.
type GatewayCandidate struct {
	Zone               zone.ZonePath        `json:"zone"`
	Contacts           []ipsec.ContactPoint `json:"contacts,omitempty"`
	WaitingDNSFamilies []string             `json:"waiting_dns_families,omitempty"`
	Fingerprint        string               `json:"fingerprint,omitempty"`
	Identity           string               `json:"identity,omitempty"`
	PublicKey          ed25519.PublicKey    `json:"public_key,omitempty"`
	Rejected           string               `json:"rejected,omitempty"`
}

// GatewayCandidates rechecks authority and key lifetimes at now, even when the
// verified revision has not changed. Bootstrap hints cannot authorize contacts.
// DNS-only addresses are left for the future online connection planner.
func GatewayCandidates(config *Config, view corestate.View, now time.Time) []GatewayCandidate {
	return gatewayCandidates(context.Background(), config, view, now, nil, nil)
}

func gatewayCandidates(ctx context.Context, config *Config, view corestate.View, now time.Time, resolver ipsec.DNSResolver, verifier *photoncrypto.Verifier) []GatewayCandidate {
	peers := gatewayCandidateZones(config, view)
	out := make([]GatewayCandidate, 0, len(peers))
	for _, peer := range peers {
		out = append(out, gatewayCandidate(ctx, config, view, peer, now, resolver, verifier))
	}
	return out
}

// Selectors only choose which concrete identities to diagnose. A literal keeps
// its configured position and missing-peer diagnosis; each glob expands from
// this exact verified view in sorted order. No expansion or trust is cached.
// Matching a zone, including one without IPsec records, grants no authority:
// gatewayContacts still checks every candidate's complete signed facts.
func gatewayCandidateZones(config *Config, view corestate.View) []zone.ZonePath {
	if config == nil {
		return nil
	}
	var peers []zone.ZonePath
	seen := make(map[zone.ZonePath]bool)
	add := func(peer zone.ZonePath) {
		if !seen[peer] {
			seen[peer] = true
			peers = append(peers, peer)
		}
	}
	for _, selector := range config.Gateway.AllowedZones {
		if !zone.HasPatternMeta(string(selector)) {
			add(selector)
			continue
		}
		if view.State == nil || view.State.Network == nil {
			continue
		}
		var matched []zone.ZonePath
		for peer := range view.State.Network.Zones {
			if peer.Valid() && !peer.IsRoot() && peer != config.ManagedZone && zone.MatchesPattern(string(selector), peer) {
				matched = append(matched, peer)
			}
		}
		slices.Sort(matched)
		for _, peer := range matched {
			add(peer)
		}
	}
	return peers
}

func gatewayCandidate(ctx context.Context, config *Config, view corestate.View, peer zone.ZonePath, now time.Time, resolver ipsec.DNSResolver, verifier *photoncrypto.Verifier) GatewayCandidate {
	candidate := GatewayCandidate{Zone: peer}
	fail := func(reason string) GatewayCandidate {
		candidate.Rejected = reason
		return candidate
	}
	if view.State == nil || view.State.Network == nil {
		return fail("verified state is absent")
	}
	network := view.State.Network
	if peer == config.ManagedZone {
		return fail("gateway is the local node")
	}
	if err := photoncrypto.VerifyPinnedRoot(network, config.TrustedRootPublicKey); err != nil {
		return fail(err.Error())
	}
	if err := verifier.VerifyChain(network, peer, now); err != nil {
		return fail(err.Error())
	}
	zs := network.Zones[peer]
	// Extract only the selected overlay so unrelated records do not authorize
	// this candidate or cause an otherwise valid candidate to be rejected.
	selected := zone.NewNetworkState()
	selected.Zones[peer] = zone.NewZoneState(peer, zs.Authority)
	for _, key := range []string{ipsec.RecordKeyProfile, ipsec.RecordKeyAddresses, ipsec.RecordKeyPorts, ipsec.RecordKeyTransportKey, ipsec.OverlayIntentRecordKey(config.Overlay.ID)} {
		record := zs.Records[key]
		if record == nil || record.Zone != peer || record.Key != key {
			return fail("missing or mismatched record: " + key)
		}
		if err := verifier.VerifyRecord(record, zs.Authority, now); err != nil {
			return fail(key + ": " + err.Error())
		}
		selected.Zones[peer].Records[key] = record
	}
	records, err := ipsec.ExtractNodeRecords(selected, peer, now)
	if err != nil {
		return fail(err.Error())
	}
	profile, key := records.Profile, records.TransportKey
	// Check before resolving contacts, including before this leaf has published
	// its transport identity. Windows leaves always advertise this capability.
	localRecords := &ipsec.NodeRecords{Profile: &ipsec.ProfileRecord{
		Role: ipsec.RoleOut, AddressFamilies: []string{ipsec.FamilyIPv4, ipsec.FamilyIPv6},
	}}
	intent := records.OverlayIntents[config.Overlay.ID]
	policyFamily, err := intent.PeerPolicyFamily(config.ManagedZone, localRecords)
	if err != nil {
		return fail("gateway policy: " + err.Error())
	}
	if !profile.Enabled || (profile.Role != ipsec.RoleIn && profile.Role != ipsec.RoleBoth) {
		return fail("gateway does not accept inbound connections")
	}
	if !slices.Contains(profile.PathModes, ipsec.PathModeFamilyRedundant) {
		return fail("gateway does not support family-redundant paths")
	}
	if key.Algorithm != ipsec.AlgorithmEd25519 {
		return fail("Windows v1 requires an Ed25519 transport key")
	}
	if (key.NotBefore != 0 && now.Unix() < key.NotBefore) || (key.NotAfter != 0 && now.Unix() >= key.NotAfter) {
		return fail("transport key is outside its validity period")
	}
	public, err := ipsec.DecodeTransportPublicKey(*key)
	if err != nil {
		return fail(err.Error())
	}
	if len(public) != ed25519.PublicKeySize || profile.TransportKeyFingerprint != key.Fingerprint {
		return fail("profile and transport key do not match")
	}
	contacts, err := ipsec.ResolveContactPoints(ctx, records.Addresses, records.Ports, now, ipsec.AddressCandidateOptions{Now: now, AllowPrivateLocal: true, DNSResolver: resolver})
	supportsFamily := func(family string) bool {
		return (policyFamily == "" || policyFamily == family) &&
			slices.Contains(profile.AddressFamilies, family) &&
			(slices.Contains(intent.PathKeys, ipsec.DefaultPathKey) || slices.Contains(intent.PathKeys, "family:"+family))
	}
	if profile.NAT.InboundReachable == ipsec.NATReachableFalse {
		return fail("gateway is not reachable inbound")
	}
	for _, contact := range contacts {
		addr, err := netip.ParseAddr(contact.Address)
		if err != nil || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
			continue
		}
		if supportsFamily(contact.Family) {
			candidate.Contacts = append(candidate.Contacts, contact)
		}
	}
	if resolver != nil && len(ipsec.PortAdvertisements(records.Ports, now)) != 0 {
		// Enumerate the families of current signed DNS advertisements even
		// when lookup fails. The documentation addresses are for this check
		// only and never enter the connection plan.
		addresses, _ := ipsec.ResolveAddressCandidates(ctx, records.Addresses, now, ipsec.AddressCandidateOptions{
			AllowPrivateLocal: true, DNSResolver: packetDeadlineResolver{},
			AllowedSources: []string{ipsec.SourceManualDNS, ipsec.SourceDiscovery},
		})
		for _, address := range addresses {
			if address.Host != "" && supportsFamily(address.Family) &&
				!slices.Contains(candidate.WaitingDNSFamilies, address.Family) &&
				!slices.ContainsFunc(candidate.Contacts, func(contact ipsec.ContactPoint) bool { return contact.Family == address.Family }) {
				candidate.WaitingDNSFamilies = append(candidate.WaitingDNSFamilies, address.Family)
			}
		}
	}
	if len(candidate.Contacts) == 0 {
		if err != nil {
			return fail(err.Error())
		}
		if resolver != nil {
			return fail("no usable signed contact")
		}
		return fail("no usable signed IP contact (DNS resolution is not performed offline)")
	}
	candidate.Fingerprint, candidate.Identity, candidate.PublicKey = key.Fingerprint, profile.IKEIdentity, public
	return candidate
}

// PlanGateway resolves signed DNS advertisements within a single bounded budget.
// Callers must run this outside the Gossip loop and discard stale completions.
func PlanGateway(ctx context.Context, config *Config, view corestate.View, now time.Time) GatewayPlan {
	return planGateway(ctx, config, view, now, controlDNS(ctx))
}
