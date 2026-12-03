package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
	photoncrypto "github.com/HiggsNet/photon/pkg/crypto"
)

var (
	errTCPObjectPullLegacy         = errors.New("peer supports short TCP object pull only")
	errTCPObjectPullDisconnected   = errors.New("gossip TCP connection lost")
	errTCPObjectPullAuthentication = errors.New("gossip TCP authentication failed")
)

const tcpObjectPullLegacyRetry = 5 * time.Minute

type GossipObjectPullDial func(context.Context, string) (net.Conn, error)

type GossipTCPPath struct {
	State         string `json:"state"`
	Protocol      string `json:"protocol,omitempty"`
	Local         string `json:"local,omitempty"`
	Remote        string `json:"remote,omitempty"`
	SinceUnix     int64  `json:"since_unix,omitempty"`
	NextRetryUnix int64  `json:"next_retry_unix,omitempty"`
	Error         string `json:"error,omitempty"`
}

type GossipTCPPeer struct {
	Outbound GossipTCPPath `json:"outbound"`
	Inbound  GossipTCPPath `json:"inbound"`
	Protocol string        `json:"protocol"`
}

type tcpObjectPullPeer struct {
	outbound, inbound *tcpObjectPullSession
	status            GossipTCPPath
	outboundError     error
	wake              chan struct{}
	lastSeen          time.Time
}

type tcpObjectPullPool struct {
	ctx         context.Context
	cancel      context.CancelFunc
	driver      *GossipDriver
	certificate tls.Certificate
	local       string
	key         ed25519.PublicKey
	dial        GossipObjectPullDial
	handshakes  chan struct{}
	responses   chan struct{}
	quotas      *gossip.PeerQuotas
	addresses   *GossipObjectPullExecutor // Shares the legacy TCP address ranking.
	mu          sync.Mutex
	peers       map[string]*tcpObjectPullPeer
	wg          sync.WaitGroup
	revision    corestate.VerifiedRevision
}

// StartPersistentObjectPull starts the TCP transport before the shared listener.
func (driver *GossipDriver) StartPersistentObjectPull(ctx context.Context, dial GossipObjectPullDial, executor *GossipObjectPullExecutor) error {
	if driver == nil {
		return ErrGossipDriverStopped
	}
	if ctx == nil {
		ctx = context.Background()
	}
	config := driver.GossipConfig()
	if driver.gossipState == nil {
		return nil
	}
	view := driver.gossipState.ReadView()
	// Legacy local names without their own Zone keys can keep using v1.
	if view.State == nil || string(view.State.ManagedZone) != config.PeerID || len(view.State.IdentityPrivateKey) != ed25519.PrivateKeySize {
		return nil
	}
	if dial == nil || executor == nil {
		return errors.New("persistent Gossip object pull requires a dialer and object-pull executor")
	}
	key := view.State.IdentityPrivateKey
	cert, err := makeGossipTCPCertificate(config.PeerID, key, time.Now())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	pool := &tcpObjectPullPool{
		ctx: ctx, cancel: cancel, driver: driver, certificate: cert, local: config.PeerID, key: key.Public().(ed25519.PublicKey),
		dial: dial, addresses: executor, handshakes: make(chan struct{}, DefaultGossipObjectPullServerConnections),
		responses: make(chan struct{}, DefaultGossipObjectPullServerConnections),
		quotas:    gossip.NewPeerQuotas(gossip.QuotaConfig{ObjectRate: 16, ObjectBurst: 16}),
		peers:     make(map[string]*tcpObjectPullPeer),
	}
	driver.mu.Lock()
	if driver.stopped || driver.tcpObjectPull != nil {
		driver.mu.Unlock()
		cancel()
		return errors.New("persistent Gossip object pull is stopped or already started")
	}
	driver.tcpObjectPull = pool
	driver.mu.Unlock()
	now := driver.schedulerForRead().clock.Now()
	pool.discoverPeers(driver.gossipDiscoveryInput("", true), now)
	return nil
}

func makeGossipTCPCertificate(peer string, private ed25519.PrivateKey, now time.Time) (tls.Certificate, error) {
	template := &x509.Certificate{Subject: pkix.Name{CommonName: peer},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	return tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: private}, err
}

func (driver *GossipDriver) persistentObjectPull() *tcpObjectPullPool {
	driver.mu.RLock()
	defer driver.mu.RUnlock()
	return driver.tcpObjectPull
}

func (p *tcpObjectPullPool) authorize(peer string, public ed25519.PublicKey) error {
	now := p.driver.schedulerForRead().clock.Now()
	view := p.driver.gossipState.ReadPeerAuthorization(peer)
	path := zone.ZonePath(peer)
	if view == nil || view.Network == nil || view.Network.IsZoneRevoked(path, now) {
		return fmt.Errorf("%w: Zone %s is unknown or revoked", errTCPObjectPullAuthentication, path)
	}
	network := view.Network
	// A parent can have authorized a peer whose first snapshot has not arrived.
	// This is a detached view. VerifyChain still verifies the original parent delegation.
	if peer != p.local && network.Zones[path] == nil && !path.IsRoot() {
		if parent := network.Zones[path.Parent()]; parent != nil {
			if delegation := parent.Delegations[path]; delegation != nil {
				network.Zones[path] = &zone.ZoneState{Path: path, Authority: &delegation.Authority}
			}
		}
	}
	if err := photoncrypto.VerifyChain(network, path, now); err != nil {
		return fmt.Errorf("%w: %s: %v", errTCPObjectPullAuthentication, path, err)
	}
	for _, key := range network.Zones[path].Authority.Keys {
		if bytes.Equal(key.Key, public) && (key.NotBefore == 0 || now.Unix() >= key.NotBefore) &&
			(key.NotAfter == 0 || now.Unix() <= key.NotAfter) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s key is not currently authorized", errTCPObjectPullAuthentication, path)
}

func (p *tcpObjectPullPool) secure(ctx context.Context, conn net.Conn, expected string) (*tls.Conn, string, error) {
	var peer string
	config := &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{gossip.ObjectPullCatalogALPN, gossip.ObjectPullALPN},
		Certificates: []tls.Certificate{p.certificate}, ClientAuth: tls.RequireAnyClientCert,
		// TLS proves possession. The committed Photon trust chain authenticates the key.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if (state.NegotiatedProtocol != gossip.ObjectPullCatalogALPN && state.NegotiatedProtocol != gossip.ObjectPullALPN) ||
				len(state.PeerCertificates) != 1 {
				return fmt.Errorf("%w: missing protocol or peer identity", errTCPObjectPullAuthentication)
			}
			cert := state.PeerCertificates[0]
			peer = cert.Subject.CommonName
			public, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok || peer == p.local || !zone.ZonePath(peer).Valid() || (expected != "" && peer != expected) {
				return fmt.Errorf("%w: unexpected peer %q", errTCPObjectPullAuthentication, peer)
			}
			return p.authorize(peer, public)
		},
	}
	secure := tls.Server(conn, config)
	if expected != "" {
		secure = tls.Client(conn, config)
	}
	if err := secure.HandshakeContext(ctx); err != nil {
		if isGossipTCPNetworkFailure(err) {
			return nil, peer, fmt.Errorf("%w: %v", errTCPObjectPullDisconnected, err)
		}
		return nil, peer, fmt.Errorf("%w: %w", errTCPObjectPullAuthentication, err)
	}
	return secure, peer, nil
}

func (p *tcpObjectPullPool) connect(ctx context.Context, peer, addr string) (*tcpObjectPullSession, error) {
	conn, err := p.dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	reply, err := gossip.ExchangeObjectPull(conn, &gossip.ObjectPullRequest{Type: gossip.ObjectPullStream, Zone: zone.ZonePath(p.local)})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: TCP negotiation: %v", errTCPObjectPullDisconnected, err)
	}
	if !reply.OK || reply.Snapshot != nil {
		_ = conn.Close()
		if reply.Error == gossip.ObjectPullUnsupportedRequest {
			return nil, errTCPObjectPullLegacy
		}
		return nil, fmt.Errorf("%w: TCP negotiation rejected: %s", errTCPObjectPullDisconnected, reply.Error)
	}
	secure, _, err := p.secure(ctx, conn, peer)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = secure.SetDeadline(time.Time{})
	return newTCPObjectPullSession(secure, peer), nil
}

func (p *tcpObjectPullPool) accept(ctx context.Context, conn net.Conn, handshakeDeadline time.Time, claimedPeer string) {
	select {
	case p.handshakes <- struct{}{}:
	case <-ctx.Done():
		return
	default:
		return
	}
	if p.authorize(p.local, p.key) != nil {
		<-p.handshakes
		_ = gossip.WriteObjectPullResponse(conn, &gossip.ObjectPullResponse{Error: "waiting for local Zone authorization"})
		return
	}
	if err := gossip.WriteObjectPullResponse(conn, &gossip.ObjectPullResponse{OK: true}); err != nil {
		<-p.handshakes
		return
	}
	handshakeCtx, cancel := context.WithDeadline(ctx, handshakeDeadline)
	secure, peer, err := p.secure(handshakeCtx, conn, "")
	cancel()
	<-p.handshakes
	if err != nil {
		p.driver.logGossip(slog.LevelDebug, "tcp_inbound_rejected", peer, "object_pull", err, nil)
		return
	}
	_ = secure.SetDeadline(time.Time{})
	if peer != claimedPeer {
		p.driver.logGossip(slog.LevelDebug, "tcp_inbound_rejected", peer, "object_pull", errTCPObjectPullAuthentication, nil)
		return
	}
	p.discover(peer)
	p.run(newTCPObjectPullSession(secure, peer), false)
}

func (p *tcpObjectPullPool) run(session *tcpObjectPullSession, outbound bool) {
	p.mu.Lock()
	peer := p.peers[session.peer]
	if peer == nil {
		p.mu.Unlock()
		session.close(ErrGossipObjectPullQueueFull)
		return
	}
	slot := &peer.inbound
	if outbound {
		slot = &peer.outbound
		peer.outboundError = nil
	}
	old := *slot
	*slot = session
	p.mu.Unlock()
	if old != nil {
		old.close(errTCPObjectPullDisconnected)
	}

	public := session.conn.ConnectionState().PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	session.run(p.ctx, p.responses, func(request *gossip.ObjectPullRequest) *gossip.ObjectPullResponse {
		if err := p.authorize(session.peer, public); err != nil {
			session.close(err)
			return &gossip.ObjectPullResponse{Error: err.Error()}
		}
		if err := p.quotas.Allow(session.peer, 0, 1, time.Now()); err != nil {
			return &gossip.ObjectPullResponse{Error: err.Error()}
		}
		if request.Type == gossip.ObjectPullCatalogPage && session.protocol == gossip.ObjectPullCatalogALPN {
			budget := p.driver.GossipConfig().MaxDatagramBytes
			if transport := p.driver.Transport(); transport != nil {
				budget = transport.MaxMessageBytes()
			}
			page, err := p.driver.buildGossipCatalogPage(request.Cursor, budget)
			if err != nil {
				return &gossip.ObjectPullResponse{Error: err.Error()}
			}
			if page == nil {
				return &gossip.ObjectPullResponse{Error: "catalog unavailable"}
			}
			return &gossip.ObjectPullResponse{OK: true, CatalogPage: page}
		}
		return p.driver.GossipObjectPullResponse(request, p.driver.schedulerForRead().clock.Now())
	})
	p.mu.Lock()
	if *slot == session {
		*slot = nil
	}
	p.mu.Unlock()
}

func (p *tcpObjectPullPool) maintain(id string, peer *tcpObjectPullPeer) {
	backoff := time.Second
	for p.ctx.Err() == nil {
		p.mu.Lock()
		expired := peer.inbound == nil && time.Since(peer.lastSeen) > 10*time.Minute
		if expired {
			delete(p.peers, id)
		}
		p.mu.Unlock()
		if expired {
			return
		}
		status := "reconnecting"
		var err error
		switch {
		case p.driver.gossipPeerRevoked(id, p.driver.schedulerForRead().clock.Now()):
			status = "peer_revoked"
			err = zone.ErrZoneRevoked
		case p.authorize(p.local, p.key) != nil:
			status = "waiting_for_local_authorization"
		default:
			p.mu.Lock()
			peer.status = GossipTCPPath{State: "dialing"}
			p.mu.Unlock()
			var session *tcpObjectPullSession
			session, err = p.dialPeer(id)
			if session != nil {
				p.run(session, true)
				err = session.failure()
				backoff = time.Second
			}
		}
		if p.ctx.Err() != nil {
			return
		}
		delay := backoff
		if errors.Is(err, errTCPObjectPullLegacy) {
			status, delay = "legacy", tcpObjectPullLegacyRetry
		}
		p.mu.Lock()
		peer.status = GossipTCPPath{State: status, NextRetryUnix: time.Now().Add(delay).Unix()}
		if err != nil {
			peer.status.Error = err.Error()
		}
		peer.outboundError = err
		p.mu.Unlock()
		timer := time.NewTimer(delay)
		select {
		case <-p.ctx.Done():
		case <-peer.wake:
			backoff = time.Second
		case <-timer.C:
			backoff = min(backoff*2, time.Minute)
		}
		timer.Stop()
	}
}

func (p *tcpObjectPullPool) dialPeer(peer string) (*tcpObjectPullSession, error) {
	now := p.driver.schedulerForRead().clock.Now()
	addresses := p.addresses.orderAddresses(peer, ResolveGossipObjectPullAddresses(p.driver.GossipPeerDiscoveryInput(peer), peer, now), now)
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%w: no TCP dial address for %s", errTCPObjectPullDisconnected, peer)
	}
	ctx, cancel := context.WithTimeout(p.ctx, gossip.ObjectPullBudget)
	defer cancel()
	var err error
	for i, addr := range addresses {
		deadline, _ := ctx.Deadline()
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(addresses)-i))
		var session *tcpObjectPullSession
		session, err = p.connect(attempt, peer, addr)
		stop()
		if session != nil {
			p.addresses.recordAddress(peer, addr, true)
			return session, nil
		}
		if errors.Is(err, errTCPObjectPullAuthentication) || errors.Is(err, errTCPObjectPullLegacy) {
			return nil, err
		}
		p.addresses.recordAddress(peer, addr, false)
	}
	return nil, err
}

func (p *tcpObjectPullPool) exchange(ctx context.Context, peerID string, request *gossip.ObjectPullRequest, requestBytes int) (response *gossip.ObjectPullResponse, address, transport string, err error) {
	if p == nil {
		return
	}
	p.mu.Lock()
	peer := p.peers[peerID]
	if peer == nil {
		p.mu.Unlock()
		return
	}
	sessions := [2]*tcpObjectPullSession{peer.outbound, peer.inbound}
	last := peer.outboundError
	p.mu.Unlock()
	for i, session := range sessions {
		if session == nil || (request.Type == gossip.ObjectPullCatalogPage && session.protocol != gossip.ObjectPullCatalogALPN) {
			continue
		}
		address = session.conn.RemoteAddr().String()
		transport = [2]string{"tcp-long-outbound", "tcp-long-inbound"}[i]
		public := session.conn.ConnectionState().PeerCertificates[0].PublicKey.(ed25519.PublicKey)
		if err = p.authorize(peerID, public); err != nil {
			session.close(err)
			return
		}
		if err = p.addresses.allowQuota(peerID, int64(requestBytes), time.Now()); err != nil {
			return
		}
		response, err = session.exchange(ctx, request)
		if !errors.Is(err, errTCPObjectPullDisconnected) || ctx.Err() != nil {
			return
		}
	}
	if (errors.Is(last, errTCPObjectPullAuthentication) || errors.Is(last, zone.ErrZoneRevoked)) && sessions == [2]*tcpObjectPullSession{} {
		return nil, "", "tcp-long-outbound", last
	}
	return nil, "", "", nil // Network path unavailable; use the compatible transport.
}

func (p *tcpObjectPullPool) discoverPeers(input GossipDiscoveryInput, now time.Time) {
	for _, id := range GossipOutboundPeers(input, now) {
		p.discover(id)
	}
}

// discover registers a dial candidate or an authenticated inbound peer.

func (p *tcpObjectPullPool) discover(id string) {
	if id == p.local || !zone.ZonePath(id).Valid() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		return
	}
	now := time.Now()
	if peer := p.peers[id]; peer != nil {
		peer.lastSeen = now
		return
	}
	if len(p.peers) >= 64 {
		return
	}
	peer := &tcpObjectPullPeer{wake: make(chan struct{}, 1), lastSeen: now}
	p.peers[id] = peer
	p.wg.Go(func() { p.maintain(id, peer) })
}

func (p *tcpObjectPullPool) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cancel()
}

func (p *tcpObjectPullPool) refresh(revision corestate.VerifiedRevision, revoked map[zone.ZonePath]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	changed := revision != p.revision
	p.revision = revision
	localRevoked := revoked[zone.ZonePath(p.local)]
	for id, peer := range p.peers {
		if localRevoked || revoked[zone.ZonePath(id)] {
			peer.closeRevoked()
			continue
		}
		if changed && (peer.status.State == "waiting_for_local_authorization" || peer.status.State == "peer_revoked" ||
			errors.Is(peer.outboundError, errTCPObjectPullAuthentication)) {
			select {
			case peer.wake <- struct{}{}:
			default:
			}
		}
	}
}

func (p *tcpObjectPullPool) revoke(peerID string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if peer := p.peers[peerID]; peer != nil {
		peer.closeRevoked()
	}
}

// The pool mutex protects the directional slots.
func (peer *tcpObjectPullPeer) closeRevoked() {
	for _, session := range []*tcpObjectPullSession{peer.outbound, peer.inbound} {
		if session != nil {
			session.close(zone.ErrZoneRevoked)
		}
	}
}

func (driver *GossipDriver) GossipTCPPeers() map[string]GossipTCPPeer {
	pool := driver.persistentObjectPull()
	if pool == nil {
		return nil
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	path := func(session *tcpObjectPullSession, status GossipTCPPath) GossipTCPPath {
		if session == nil {
			if status.State == "" {
				status.State = "disconnected"
			}
			return status
		}
		return GossipTCPPath{State: "connected", Protocol: session.protocol, Local: session.conn.LocalAddr().String(),
			Remote: session.conn.RemoteAddr().String(), SinceUnix: session.connected.Unix()}
	}
	result := make(map[string]GossipTCPPeer, len(pool.peers))
	for id, peer := range pool.peers {
		result[id] = GossipTCPPeer{path(peer.outbound, peer.status), path(peer.inbound, GossipTCPPath{}), gossip.ObjectPullALPN}
	}
	return result
}
