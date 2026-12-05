package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	"github.com/HiggsNet/photon/pkg/core/zone"
	photoncrypto "github.com/HiggsNet/photon/pkg/crypto"
)

const maxGossipTCPDelegationProof = 64 << 10

var gossipTCPDelegationProofOID = asn1.ObjectIdentifier{2, 25, 269938598, 1}

func (p *tcpTransport) bootstrapPending() bool {
	if p == nil || !p.pending.Load() {
		return false
	}
	if p.authorize(p.local, p.key, nil) != nil {
		return true
	}
	p.pending.Store(false)
	return false
}

func (p *tcpTransport) delegationCertificate(bootstrap bool) (*tls.Certificate, error) {
	view := p.state.ReadPeerAuthorization(p.local)
	path, now := zone.ZonePath(p.local), p.now()
	if view == nil || view.Network == nil || view.Network.IsZoneRevoked(path, now) {
		return nil, fmt.Errorf("%w: local Zone is not authorized", errTCPObjectPullAuthentication)
	}
	if err := photoncrypto.VerifyChain(view.Network, path, now); err != nil {
		return nil, fmt.Errorf("%w: %v", errTCPObjectPullAuthentication, err)
	}
	if err := authorizeGossipTCPKey(path, view.Network.Zones[path].Authority, p.key, now); err != nil {
		return nil, err
	}
	proof := make([]*zone.Delegation, 0)
	for current := path; !current.IsRoot(); current = current.Parent() {
		proof = append(proof, gossipTCPDelegation(view.Network, current))
	}
	encoded, err := json.Marshal(proof)
	if err != nil {
		return nil, err
	}
	if len(encoded) > maxGossipTCPDelegationProof {
		if bootstrap {
			return nil, fmt.Errorf("%w: bootstrap delegation chain is too large", errTCPObjectPullAuthentication)
		}
		return &p.certificate, nil
	}
	private := p.certificate.PrivateKey.(ed25519.PrivateKey)
	certificate, err := makeGossipTCPCertificate(p.local, private, time.Now(), pkix.Extension{Id: gossipTCPDelegationProofOID, Value: encoded})
	return &certificate, err
}

func gossipTCPDelegation(network *zone.NetworkState, path zone.ZonePath) *zone.Delegation {
	if parent := network.Zones[path.Parent()]; parent != nil && parent.Delegations[path] != nil {
		return parent.Delegations[path]
	}
	if current := network.Zones[path]; current != nil {
		for _, proof := range current.ParentProof {
			if proof != nil && proof.ZoneName == path {
				return proof
			}
		}
	}
	return nil
}

func gossipTCPPeerProof(certificate *x509.Certificate, protocol string) []byte {
	if protocol == gossip.ObjectPullBootstrapALPN {
		// The bootstrap server checks the joining client's committed grant.
		return nil
	}
	return gossipTCPCertificateProof(certificate)
}

func gossipTCPCertificateProof(certificate *x509.Certificate) []byte {
	for _, extension := range certificate.Extensions {
		if extension.Id.Equal(gossipTCPDelegationProofOID) {
			return extension.Value
		}
	}
	return nil
}

func decodeGossipTCPDelegationProof(path zone.ZonePath, encoded []byte) ([]*zone.Delegation, error) {
	var proof []*zone.Delegation
	if len(encoded) == 0 || len(encoded) > maxGossipTCPDelegationProof || json.Unmarshal(encoded, &proof) != nil || len(proof) != len(path.Ancestors())-1 {
		return nil, fmt.Errorf("%w: invalid delegation chain for %s", errTCPObjectPullAuthentication, path)
	}
	for current, i := path, 0; !current.IsRoot(); current, i = current.Parent(), i+1 {
		delegation := proof[i]
		if delegation == nil || delegation.ZoneName != current || delegation.Authority.Zone != current {
			return nil, fmt.Errorf("%w: missing delegation for %s", errTCPObjectPullAuthentication, current)
		}
	}
	return proof, nil
}

func addGossipTCPDelegationProof(network *zone.NetworkState, path zone.ZonePath, encoded []byte) error {
	proof, err := decodeGossipTCPDelegationProof(path, encoded)
	if err != nil {
		return err
	}
	for _, delegation := range proof {
		current := delegation.ZoneName
		state := network.Zones[current]
		known := gossipTCPDelegation(network, current)
		if (known != nil && !bytes.Equal(known.AuthorityHash, delegation.AuthorityHash)) ||
			(state != nil && state.Authority != nil && !bytes.Equal(photoncrypto.AuthorityHash(state.Authority), delegation.AuthorityHash)) {
			return fmt.Errorf("%w: delegation for %s conflicts with committed state", errTCPObjectPullAuthentication, current)
		}
		if state == nil {
			state = &zone.ZoneState{Path: current}
			network.Zones[current] = state
		}
		if state.Authority == nil {
			state.Authority = &delegation.Authority
		}
		if known == nil {
			state.ParentProof = []*zone.Delegation{delegation}
		}
	}
	return nil
}

func (p *tcpTransport) authorizeBootstrapServer(peer string, public ed25519.PublicKey, certificate *x509.Certificate) error {
	return p.verifyBootstrapProof(zone.ZonePath(peer), public, gossipTCPCertificateProof(certificate))
}

func (p *tcpTransport) verifyBootstrapProof(path zone.ZonePath, public ed25519.PublicKey, encoded []byte) error {
	now := p.now()
	view := p.state.ReadPeerAuthorization(path.String())
	if len(p.rootKey) != ed25519.PublicKeySize || view == nil || view.Network == nil || view.Network.IsZoneRevoked(path, now) {
		return fmt.Errorf("%w: bootstrap server %s has no trusted root or is revoked", errTCPObjectPullAuthentication, path)
	}
	proof, err := decodeGossipTCPDelegationProof(path, encoded)
	if err != nil {
		return err
	}
	// Use only the configured root as the trust anchor. The proof is used
	// for this connection and never written to the store by the handshake.
	network := zone.NewNetworkState()
	network.Zones[zone.RootZone] = zone.NewZoneState(zone.RootZone, photoncrypto.ConfiguredRootAuthority(p.rootKey))
	for _, delegation := range proof {
		current := delegation.ZoneName
		if known := gossipTCPDelegation(view.Network, current); known != nil &&
			(delegation.AuthorityEpoch < known.AuthorityEpoch || (delegation.AuthorityEpoch == known.AuthorityEpoch &&
				!bytes.Equal(delegation.AuthorityHash, known.AuthorityHash))) {
			return fmt.Errorf("%w: bootstrap delegation for %s conflicts with committed state", errTCPObjectPullAuthentication, current)
		}
		network.Zones[current] = &zone.ZoneState{Path: current, Authority: &delegation.Authority, ParentProof: []*zone.Delegation{delegation}}
	}
	if err := photoncrypto.VerifyChain(network, path, now); err != nil {
		return fmt.Errorf("%w: %v", errTCPObjectPullAuthentication, err)
	}
	return authorizeGossipTCPKey(path, network.Zones[path].Authority, public, now)
}

func (p *tcpTransport) dialBootstrap(ctx context.Context, round *objectPullRound, peer string) (*tcpSession, error) {
	if p.state.IsZoneRevoked(zone.ZonePath(p.local), p.now()) || p.state.IsZoneRevoked(zone.ZonePath(peer), p.now()) {
		return nil, zone.ErrZoneRevoked
	}
	session, err := p.dialPeer(ctx, peer, true)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err = p.ctx.Err(); err != nil {
		session.close(err)
		return nil, err
	}
	p.wg.Go(func() {
		stop := context.AfterFunc(round.ctx, func() { session.close(round.ctx.Err()) })
		defer stop()
		session.run(p.ctx, p.responses, func(*gossip.ObjectPullRequest) *gossip.ObjectPullResponse {
			return &gossip.ObjectPullResponse{Error: gossip.ObjectPullUnsupportedRequest}
		})
	})
	return session, nil
}

func (p *tcpTransport) exchangeBootstrap(ctx context.Context, session *tcpSession, request *gossip.ObjectPullRequest, idleBudget time.Duration) (*gossip.ObjectPullResponse, tcpExchangeResult, error) {
	result := tcpExchangeResult{addr: session.conn.RemoteAddr().String(), path: "tcp-long-bootstrap"}
	if p.state.IsZoneRevoked(zone.ZonePath(p.local), p.now()) || p.state.IsZoneRevoked(zone.ZonePath(session.peer), p.now()) {
		session.close(zone.ErrZoneRevoked)
		return nil, result, zone.ErrZoneRevoked
	}
	certificate := session.conn.ConnectionState().PeerCertificates[0]
	if err := p.authorizeBootstrapServer(session.peer, certificate.PublicKey.(ed25519.PublicKey), certificate); err != nil {
		session.close(err)
		return nil, result, err
	}
	accountQuota := request.Type != gossip.ObjectPullCatalogPage || p.short.config.PaceQuota
	if accountQuota {
		payload, err := gossip.EncodeObjectPullRequest(request)
		if err != nil {
			return nil, result, err
		}
		if err := p.short.accountRequest(ctx, session.peer, int64(len(payload)), time.Now()); err != nil {
			return nil, result, err
		}
	}
	reply, err := session.exchange(ctx, request, idleBudget)
	if err == nil && accountQuota {
		err = p.short.accountResponse(ctx, session.peer, reply, &result, time.Now())
	}
	return reply, result, err
}
