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
	"slices"
	"sync"
	"sync/atomic"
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

type TCPDial func(context.Context, string) (net.Conn, error)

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

type tcpPeer struct {
	outbound, inbound *tcpSession
	status            GossipTCPPath
	outboundError     error
	wake              chan struct{}
	lastSeen          time.Time
}

// TCPConfig supplies the platform TCP I/O and outbound pull driver.
// A nil listener allows outbound-only operation. A nil dialer selects short TCP.
// A nil object-pull driver allows serving requests without outbound workers.
type TCPConfig struct {
	Listener           net.Listener
	Dial               TCPDial
	ObjectPull         *ObjectPullDriver
	Workers            int
	QueueSize          int
	MaxConnections     int
	ConnectionDeadline time.Duration
}

type tcpTransport struct {
	ctx       context.Context
	cancel    context.CancelFunc
	state     GossipStateStore
	now       func() time.Time
	discovery func(string) GossipDiscoveryInput
	log       func(slog.Level, string, string, string, error, map[string]any)
	respond   func(*gossip.ObjectPullRequest, bool, time.Time) *gossip.ObjectPullResponse
	listener  net.Listener
	short     *tcpClient
	wg        sync.WaitGroup

	certificate tls.Certificate
	local       string
	key         ed25519.PublicKey
	rootKey     ed25519.PublicKey
	pending     atomic.Bool
	dial        TCPDial
	handshakes  chan struct{}
	responses   chan struct{}
	bootstraps  chan struct{}
	quotas      *gossip.PeerQuotas

	mu        sync.Mutex
	peers     *peerTable
	peerCount int
	revision  corestate.VerifiedRevision
}

// StartTCP starts the shared TCP listener and outbound workers. On success,
// the driver owns the supplied listener and closes it when stopped.
func (driver *GossipDriver) StartTCP(ctx context.Context, config TCPConfig) error {
	if driver == nil {
		return ErrGossipDriverStopped
	}
	if config.Dial != nil && config.ObjectPull == nil {
		return ErrObjectPullDriverRequired
	}
	if config.Listener == nil && config.ObjectPull == nil {
		return ErrGossipObjectPullListenerRequired
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithCancel(ctx)
	tcp := &tcpTransport{
		ctx: ctx, cancel: cancel, state: driver.gossipState, listener: config.Listener, peers: &driver.transport.peers,
		now:       func() time.Time { return driver.schedulerForRead().clock.Now() },
		discovery: driver.GossipPeerDiscoveryInput, log: driver.logGossip,
	}
	if err := tcp.configurePersistentConnections(config.Dial, driver.GossipConfig().PeerID); err != nil {
		cancel()
		return err
	}

	driver.mu.Lock()
	if driver.stopped {
		driver.mu.Unlock()
		cancel()
		return ErrGossipDriverStopped
	}
	driver.transport.mu.Lock()
	if driver.transport.tcp != nil {
		driver.transport.mu.Unlock()
		driver.mu.Unlock()
		cancel()
		return ErrGossipTCPAlreadyStarted
	}
	driver.transport.tcp = tcp
	if pulls := config.ObjectPull; pulls != nil {
		driver.configureObjectPull(pulls)
		tcp.short = newTCPClient(pulls.transport.short.config, &driver.transport.peers)
		driver.transport.short = tcp.short
		pulls.start(ctx, &driver.transport, driver.completions, config.Workers, config.QueueSize)
		driver.objectPull = pulls
	}
	tcp.respond = driver.objectPull.serveRequest
	tcp.start(config)
	driver.transport.mu.Unlock()
	driver.mu.Unlock()

	if tcp.dial != nil {
		now := driver.schedulerForRead().clock.Now()
		tcp.discoverPeers(driver.gossipDiscoveryInput("", true), now)
	}
	return nil
}

func (p *tcpTransport) configurePersistentConnections(dial TCPDial, peerID string) error {
	if dial == nil || p.state == nil {
		return nil
	}
	view := p.state.ReadView()
	// Legacy local names without their own Zone keys can keep using v1.
	if view.State == nil || string(view.State.ManagedZone) != peerID || len(view.State.IdentityPrivateKey) != ed25519.PrivateKeySize {
		return nil
	}
	key := view.State.IdentityPrivateKey
	cert, err := makeGossipTCPCertificate(peerID, key, time.Now())
	if err != nil {
		return err
	}
	p.local, p.key, p.certificate = peerID, key.Public().(ed25519.PublicKey), cert
	p.rootKey = append(ed25519.PublicKey(nil), view.State.TrustedRootPublicKey...)
	p.pending.Store(len(p.rootKey) == ed25519.PublicKeySize && gossip.AutoJoinPending(view.State))
	p.dial = dial
	p.handshakes = make(chan struct{}, DefaultGossipObjectPullServerConnections)
	p.responses = make(chan struct{}, DefaultGossipObjectPullServerConnections)
	p.bootstraps = make(chan struct{}, DefaultGossipObjectPullServerConnections)
	p.quotas = gossip.NewPeerQuotas(gossip.QuotaConfig{ObjectRate: 16, ObjectBurst: 16})
	return nil
}

func (p *tcpTransport) start(config TCPConfig) {
	if p.listener != nil {
		if config.MaxConnections <= 0 {
			config.MaxConnections = DefaultGossipObjectPullServerConnections
		}
		if config.ConnectionDeadline <= 0 {
			config.ConnectionDeadline = DefaultGossipObjectPullConnectionDeadline
		}
		p.wg.Go(func() { p.serve(config.MaxConnections, config.ConnectionDeadline) })
	}
}

func makeGossipTCPCertificate(peer string, private ed25519.PrivateKey, now time.Time, extensions ...pkix.Extension) (tls.Certificate, error) {
	template := &x509.Certificate{Subject: pkix.Name{CommonName: peer},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtraExtensions: extensions}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	return tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: private}, err
}

func (p *tcpTransport) authorize(peer string, public ed25519.PublicKey) error {
	now := p.now()
	view := p.state.ReadPeerAuthorization(peer)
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
	return authorizeGossipTCPKey(path, network.Zones[path].Authority, public, now)
}

func authorizeGossipTCPKey(path zone.ZonePath, authority *zone.ZoneAuthority, public ed25519.PublicKey, now time.Time) error {
	for _, key := range authority.Keys {
		if bytes.Equal(key.Key, public) && (key.NotBefore == 0 || now.Unix() >= key.NotBefore) &&
			(key.NotAfter == 0 || now.Unix() <= key.NotAfter) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s key is not currently authorized", errTCPObjectPullAuthentication, path)
}

func (p *tcpTransport) secure(ctx context.Context, conn net.Conn, expected string, bootstrap bool) (*tls.Conn, string, error) {
	var peer string
	protocols := configuredGossipTCPProtocols(expected, bootstrap)
	config := &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: protocols,
		Certificates: []tls.Certificate{p.certificate}, ClientAuth: tls.RequireAnyClientCert,
		// TLS proves possession. The committed Photon trust chain authenticates the key.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			protocol := state.NegotiatedProtocol
			if !slices.Contains(protocols, protocol) || len(state.PeerCertificates) != 1 {
				return fmt.Errorf("%w: missing protocol or peer identity", errTCPObjectPullAuthentication)
			}
			cert := state.PeerCertificates[0]
			peer = cert.Subject.CommonName
			public, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok || peer == p.local || !zone.ZonePath(peer).Valid() || (expected != "" && peer != expected) {
				return fmt.Errorf("%w: unexpected peer %q", errTCPObjectPullAuthentication, peer)
			}
			if bootstrap {
				return p.authorizeBootstrapServer(peer, public, cert)
			}
			return p.authorize(peer, public)
		},
	}
	secure := tls.Server(conn, config)
	if expected != "" {
		secure = tls.Client(conn, config)
	} else {
		// With no configured certificate Go calls GetCertificate even when
		// the client has no DNS name to send in SNI.
		config.Certificates = nil
		config.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if slices.Contains(hello.SupportedProtos, gossip.ObjectPullBootstrapALPN) {
				return p.bootstrapCertificate()
			}
			return &p.certificate, nil
		}
	}
	if err := secure.HandshakeContext(ctx); err != nil {
		if isGossipTCPNetworkFailure(err) {
			return nil, peer, fmt.Errorf("%w: %v", errTCPObjectPullDisconnected, err)
		}
		return nil, peer, fmt.Errorf("%w: %w", errTCPObjectPullAuthentication, err)
	}
	return secure, peer, nil
}

func configuredGossipTCPProtocols(expected string, bootstrap bool) []string {
	if bootstrap {
		return []string{gossip.ObjectPullBootstrapALPN}
	}
	protocols := []string{gossip.ObjectPullCatalogALPN, gossip.ObjectPullALPN}
	if expected == "" {
		protocols = append(protocols, gossip.ObjectPullBootstrapALPN)
	}
	return protocols
}

func (p *tcpTransport) connect(ctx context.Context, peer, addr string, bootstrap bool) (*tcpSession, error) {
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
	secure, _, err := p.secure(ctx, conn, peer, bootstrap)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = secure.SetDeadline(time.Time{})
	return newTCPSession(secure, peer), nil
}

func (p *tcpTransport) accept(ctx context.Context, conn net.Conn, handshakeDeadline time.Time, claimedPeer string) {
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
	secure, peer, err := p.secure(handshakeCtx, conn, "", false)
	cancel()
	<-p.handshakes
	if err != nil {
		p.log(slog.LevelDebug, "tcp_inbound_rejected", peer, "object_pull", err, nil)
		return
	}
	_ = secure.SetDeadline(time.Time{})
	if peer != claimedPeer {
		p.log(slog.LevelDebug, "tcp_inbound_rejected", peer, "object_pull", errTCPObjectPullAuthentication, nil)
		return
	}
	session := newTCPSession(secure, peer)
	if session.protocol == gossip.ObjectPullBootstrapALPN {
		select {
		case p.bootstraps <- struct{}{}:
			defer func() { <-p.bootstraps }()
		default:
			return
		}
		p.serveSession(session)
		return
	}
	p.discover(peer)
	p.run(session, false)
}

func (p *tcpTransport) run(session *tcpSession, outbound bool) {
	p.mu.Lock()
	peer := p.peers.tcpPeer(session.peer)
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

	p.serveSession(session)
	p.mu.Lock()
	if *slot == session {
		*slot = nil
	}
	p.mu.Unlock()
}

func (p *tcpTransport) serveSession(session *tcpSession) {
	public := session.conn.ConnectionState().PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	session.run(p.ctx, p.responses, func(request *gossip.ObjectPullRequest) *gossip.ObjectPullResponse {
		if session.protocol == gossip.ObjectPullBootstrapALPN && p.state.IsZoneRevoked(zone.ZonePath(p.local), p.now()) {
			session.close(zone.ErrZoneRevoked)
			return &gossip.ObjectPullResponse{Error: zone.ErrZoneRevoked.Error()}
		}
		if err := p.authorize(session.peer, public); err != nil {
			session.close(err)
			return &gossip.ObjectPullResponse{Error: err.Error()}
		}
		if err := p.quotas.Allow(session.peer, 0, 1, time.Now()); err != nil {
			return &gossip.ObjectPullResponse{Error: err.Error()}
		}
		return p.respond(request, session.protocol != gossip.ObjectPullALPN, p.now())
	})
}

func (p *tcpTransport) maintain(id string, peer *tcpPeer) {
	backoff := time.Second
	for p.ctx.Err() == nil {
		p.mu.Lock()
		expired := peer.inbound == nil && time.Since(peer.lastSeen) > 10*time.Minute
		if expired {
			p.peers.setTCP(id, nil)
			p.peerCount--
		}
		p.mu.Unlock()
		if expired {
			return
		}
		status := "reconnecting"
		var err error
		switch {
		case p.state.IsZoneRevoked(zone.ZonePath(id), p.now()):
			status = "peer_revoked"
			err = zone.ErrZoneRevoked
		case p.authorize(p.local, p.key) != nil:
			status = "waiting_for_local_authorization"
		default:
			p.mu.Lock()
			peer.status = GossipTCPPath{State: "dialing"}
			p.mu.Unlock()
			var session *tcpSession
			session, err = p.dialPeer(p.ctx, id, false)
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

func (p *tcpTransport) dialPeer(ctx context.Context, peer string, bootstrap bool) (*tcpSession, error) {
	now := p.now()
	addresses := p.short.orderAddresses(peer, ResolveGossipObjectPullAddresses(p.discovery(peer), peer, now), now)
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%w: no TCP dial address for %s", errTCPObjectPullDisconnected, peer)
	}
	ctx, cancel := context.WithTimeout(ctx, gossip.ObjectPullBudget)
	defer cancel()
	var err error
	for i, addr := range addresses {
		deadline, _ := ctx.Deadline()
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(addresses)-i))
		var session *tcpSession
		session, err = p.connect(attempt, peer, addr, bootstrap)
		stop()
		if session != nil {
			p.short.recordAddress(peer, addr, true)
			return session, nil
		}
		if errors.Is(err, errTCPObjectPullAuthentication) || errors.Is(err, errTCPObjectPullLegacy) {
			return nil, err
		}
		p.short.recordAddress(peer, addr, false)
	}
	return nil, err
}

func (p *tcpTransport) exchangeLong(ctx context.Context, peerID string, request *gossip.ObjectPullRequest, requestBytes int) (response *gossip.ObjectPullResponse, address, transport string, err error) {
	if p == nil {
		return
	}
	p.mu.Lock()
	peer := p.peers.tcpPeer(peerID)
	if peer == nil {
		p.mu.Unlock()
		return
	}
	sessions := [2]*tcpSession{peer.outbound, peer.inbound}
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
		if err = p.short.allowQuota(peerID, int64(requestBytes), time.Now()); err != nil {
			return
		}
		response, err = session.exchange(ctx, request)
		if !errors.Is(err, errTCPObjectPullDisconnected) || ctx.Err() != nil {
			return
		}
	}
	if (errors.Is(last, errTCPObjectPullAuthentication) || errors.Is(last, zone.ErrZoneRevoked)) && sessions == [2]*tcpSession{} {
		return nil, "", "tcp-long-outbound", last
	}
	return nil, "", "", nil // Network path unavailable; use the compatible transport.
}

func (p *tcpTransport) discoverPeers(input GossipDiscoveryInput, now time.Time) {
	if p.dial == nil {
		return
	}
	for _, id := range GossipOutboundPeers(input, now) {
		p.discover(id)
	}
}

// discover registers a dial candidate or an authenticated inbound peer.
func (p *tcpTransport) discover(id string) {
	if p.dial == nil || id == p.local || !zone.ZonePath(id).Valid() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		return
	}
	now := time.Now()
	if peer := p.peers.tcpPeer(id); peer != nil {
		peer.lastSeen = now
		return
	}
	if p.peerCount >= 64 {
		return
	}
	peer := &tcpPeer{wake: make(chan struct{}, 1), lastSeen: now}
	p.peers.setTCP(id, peer)
	p.peerCount++
	p.wg.Go(func() { p.maintain(id, peer) })
}

func (p *tcpTransport) stop() {
	if p == nil {
		return
	}
	// Serialize cancellation with the discovery path that starts peer workers.
	p.mu.Lock()
	p.cancel()
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *tcpTransport) refresh(revision corestate.VerifiedRevision, revoked map[zone.ZonePath]bool) {
	if p.dial == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	changed := revision != p.revision
	p.revision = revision
	localRevoked := revoked[zone.ZonePath(p.local)]
	for id, peer := range p.peers.tcpPeers() {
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

func (p *tcpTransport) revoke(peerID string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if peer := p.peers.tcpPeer(peerID); peer != nil {
		peer.closeRevoked()
	}
}

// The TCP driver mutex protects the directional slots.
func (peer *tcpPeer) closeRevoked() {
	for _, session := range []*tcpSession{peer.outbound, peer.inbound} {
		if session != nil {
			session.close(zone.ErrZoneRevoked)
		}
	}
}

func (driver *GossipDriver) GossipTCPPeers() map[string]GossipTCPPeer {
	return driver.transport.tcpForRead().peerStatus()
}

func (p *tcpTransport) peerStatus() map[string]GossipTCPPeer {
	if p == nil || p.dial == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	path := func(session *tcpSession, status GossipTCPPath) GossipTCPPath {
		if session == nil {
			if status.State == "" {
				status.State = "disconnected"
			}
			return status
		}
		return GossipTCPPath{State: "connected", Protocol: session.protocol, Local: session.conn.LocalAddr().String(),
			Remote: session.conn.RemoteAddr().String(), SinceUnix: session.connected.Unix()}
	}
	result := make(map[string]GossipTCPPeer, p.peerCount)
	for id, peer := range p.peers.tcpPeers() {
		result[id] = GossipTCPPeer{path(peer.outbound, peer.status), path(peer.inbound, GossipTCPPath{}), gossip.ObjectPullALPN}
	}
	return result
}
