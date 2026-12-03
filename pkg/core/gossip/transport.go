package gossip

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrUnknownPeer        = errors.New("unknown gossip peer")
	ErrAddrMismatch       = errors.New("gossip peer address mismatch")
	ErrMessageTooLarge    = errors.New("gossip message too large")
	ErrDatagramIORequired = errors.New("gossip datagram I/O is required")
)

type Clock func() time.Time

type UDPConfig struct {
	PeerID          string
	KnownPeers      map[string]*net.UDPAddr
	MaxMessageBytes int
	Replay          *ReplayWindow
	Quotas          *PeerQuotas
	Clock           Clock
	Log             func(Event)
}

// DatagramIO is the injected packet-socket capability used by UDPTransport.
// Its implementation owns bind/read/write/deadline/close; UDPTransport owns
// gossip wire encoding, validation and peer/address policy.
type DatagramIO interface {
	ReadDatagram(buffer []byte) (int, *net.UDPAddr, error)
	WriteDatagram(payload []byte, addr *net.UDPAddr) (int, error)
	LocalAddr() *net.UDPAddr
	SetReadDeadline(time.Time) error
	Close() error
}

type UDPTransport struct {
	datagram        DatagramIO
	peerID          string
	peerMu          sync.RWMutex
	peers           UDPPeerTable
	maxMessageBytes int
	replay          *ReplayWindow
	quotas          *PeerQuotas
	clock           Clock
	log             func(Event)
}

// UDPPeer contains the UDP state for a single peer. UDPTransport serializes access.
type UDPPeer struct {
	known      bool
	outbound   []*net.UDPAddr
	remembered *net.UDPAddr
	recent     recentInboundPath
	observed   observedPath
	addresses  map[string]*addrState
	sent       peerSentAddresses
}

// UDPPeerTable lets the host store UDP and TCP state under one peer ID.
type UDPPeerTable interface {
	UDPPeer(string) *UDPPeer
	SetUDPPeer(string, *UDPPeer)
	UDPPeers() map[string]*UDPPeer
}

type udpPeerMap map[string]*UDPPeer

func (peers udpPeerMap) UDPPeer(id string) *UDPPeer    { return peers[id] }
func (peers udpPeerMap) UDPPeers() map[string]*UDPPeer { return peers }
func (peers udpPeerMap) SetUDPPeer(id string, peer *UDPPeer) {
	if peer == nil {
		delete(peers, id)
	} else {
		peers[id] = peer
	}
}

// BindPeerTable transfers peer state before receiving. Nil detaches into a local table.
func (t *UDPTransport) BindPeerTable(table UDPPeerTable) {
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	if table == nil {
		table = make(udpPeerMap)
	}
	if t.peers != nil {
		for id, peer := range t.peers.UDPPeers() {
			table.SetUDPPeer(id, peer)
		}
	}
	t.peers = table
}

var emptyUDPPeer UDPPeer

func (t *UDPTransport) peer(id string) *UDPPeer {
	if t.peers != nil {
		if peer := t.peers.UDPPeer(id); peer != nil {
			return peer
		}
	}
	return &emptyUDPPeer
}

func (t *UDPTransport) ensurePeer(id string) *UDPPeer {
	if t.peers == nil {
		t.peers = make(udpPeerMap)
	}
	peer := t.peers.UDPPeer(id)
	if peer == nil {
		peer = &UDPPeer{}
		t.peers.SetUDPPeer(id, peer)
	}
	return peer
}

type peerSentAddresses struct {
	last string
	ping string
}

type addrState struct {
	SuccessCount int
	FailureCount int
	LastSuccess  time.Time
	LastFailure  time.Time
	BackoffUntil time.Time
	LastAttempt  time.Time
}

type recentInboundPath struct {
	Addr  *net.UDPAddr
	Until time.Time
}

const (
	addrFailureBackoffThreshold = 2
	addrFailureBackoffBase      = 500 * time.Millisecond
	addrFailureBackoffMax       = 30 * time.Second
	addrSuccessResetAfter       = 2 * time.Minute
	recentInboundPathTTL        = time.Minute
)

type Packet struct {
	Message *Message
	Addr    *net.UDPAddr
	Bytes   int
}

type Event struct {
	Direction string
	PeerID    string
	Type      MessageType
	Addr      string
	Bytes     int
	Zones     int
	Records   int
	Duration  time.Duration
	Error     string
	Reason    string

	QuotaRequestedBytes     int64
	QuotaRequestedObjects   int64
	QuotaAvailableBytes     int64
	QuotaAvailableObjects   int64
	QuotaByteRate           int64
	QuotaByteBurst          int64
	QuotaObjectRate         int64
	QuotaObjectBurst        int64
	QuotaLastRefillUnixNano int64
}

type observedPath struct {
	Paths       []ObservedPath
	PreferFirst bool
}

// ObservedPath is a verified short-lived inbound UDP path for a peer.
type ObservedPath struct {
	Addr  *net.UDPAddr
	Until time.Time
}

func NewUDPTransport(config UDPConfig, datagram DatagramIO) (*UDPTransport, error) {
	if config.PeerID == "" {
		return nil, errors.New("local gossip peer id is empty")
	}
	if datagram == nil {
		return nil, ErrDatagramIORequired
	}
	maxMessageBytes := config.MaxMessageBytes
	if maxMessageBytes <= 0 {
		maxMessageBytes = DefaultMaxMessage
	}
	clock := config.Clock
	if clock == nil {
		clock = time.Now
	}
	replay := config.Replay
	if replay == nil {
		replay = NewReplayWindow(0)
	}
	t := &UDPTransport{
		datagram:        datagram,
		peerID:          config.PeerID,
		maxMessageBytes: maxMessageBytes,
		replay:          replay,
		quotas:          config.Quotas,
		clock:           clock,
		log:             config.Log,
	}
	if len(config.KnownPeers) > 0 {
		t.SetPeers(config.KnownPeers)
	}
	return t, nil
}

// MaxMessageBytes returns the configured datagram size limit.
func (t *UDPTransport) MaxMessageBytes() int {
	if t == nil {
		return DefaultDatagramBudget
	}
	return t.maxMessageBytes
}

// ChunkSendBudget uses this transport's actual limiter, including custom rates.
func (t *UDPTransport) ChunkSendBudget(chunks int) time.Duration {
	if t == nil || t.quotas == nil {
		return ChunkTransferTTL
	}
	return t.quotas.config.TransferBudget(int64(chunks)*int64(t.maxMessageBytes), int64(chunks))
}

// PeerID returns the local peer ID attached to outbound messages.
func (t *UDPTransport) PeerID() string {
	if t == nil {
		return ""
	}
	return t.peerID
}

func (t *UDPTransport) Close() error {
	if t == nil || t.datagram == nil {
		return nil
	}
	return t.datagram.Close()
}

func (t *UDPTransport) LocalAddr() *net.UDPAddr {
	if t == nil || t.datagram == nil {
		return nil
	}
	return t.datagram.LocalAddr()
}

func (t *UDPTransport) SetReadDeadline(deadline time.Time) error {
	if t == nil || t.datagram == nil {
		return nil
	}
	return t.datagram.SetReadDeadline(deadline)
}

func (t *UDPTransport) Send(peerID string, message *Message) error {
	if message != nil && message.Type == MessagePing {
		t.peerMu.Lock()
		if peer := t.peer(peerID); peer != &emptyUDPPeer {
			peer.sent.ping = ""
		}
		t.peerMu.Unlock()
	}
	addrs := t.sendAddrsFor(peerID)
	if len(addrs) == 0 {
		start := t.now()
		event := Event{Direction: "send", PeerID: peerID}
		if message != nil {
			event.Type = message.Type
			event.Zones, event.Records = MessageObjectCounts(message)
		}
		t.logEvent(event, ErrUnknownPeer, start)
		return ErrUnknownPeer
	}
	return t.sendToAddrs(peerID, message, addrs)
}

// SendTo replies to a known peer at an explicit address. It is intended for
// request-scoped responses to an address that UDPTransport.Receive has just
// validated and returned. It does not install addr as a durable outbound or
// observed path.
func (t *UDPTransport) SendTo(peerID string, addr *net.UDPAddr, message *Message) error {
	if t == nil || addr == nil {
		return ErrUnknownPeer
	}
	if err := t.validatePeer(peerID); err != nil {
		start := t.now()
		event := Event{Direction: "send", PeerID: peerID, Addr: udpAddrString(addr)}
		if message != nil {
			event.Type = message.Type
			event.Zones, event.Records = MessageObjectCounts(message)
		}
		t.logEvent(event, err, start)
		return err
	}
	copied := *addr
	return t.sendToAddrs(peerID, message, []*net.UDPAddr{&copied})
}

func (t *UDPTransport) sendToAddrs(peerID string, message *Message, addrs []*net.UDPAddr) error {
	start := t.now()
	event := Event{Direction: "send", PeerID: peerID}
	if message != nil {
		event.Type = message.Type
		event.Zones, event.Records = MessageObjectCounts(message)
	}

	if message == nil {
		err := errors.New("gossip message is nil")
		t.logEvent(event, err, start)
		return err
	}
	message.PeerID = t.peerID
	if message.Nonce == 0 {
		nonce, err := randomNonce()
		if err != nil {
			t.logEvent(event, err, start)
			return err
		}
		message.Nonce = nonce
	}
	if message.Timestamp == 0 {
		message.Timestamp = t.now().Unix()
	}
	data, err := MarshalMessage(message)
	if err != nil {
		t.logEvent(event, err, start)
		return err
	}
	event.Bytes = len(data)
	if len(data) > t.maxMessageBytes {
		t.logEvent(event, ErrMessageTooLarge, start)
		return ErrMessageTooLarge
	}
	if t.quotas != nil {
		if err := t.quotas.Allow(peerID, int64(len(data)), objectCost(message), t.now()); err != nil {
			t.logEvent(event, err, start)
			return err
		}
	}

	var lastErr error
	var sentAddr *net.UDPAddr
	for _, addr := range addrs {
		event.Addr = addr.String()
		t.recordAddrAttempt(peerID, addr.String())
		_, lastErr = t.datagram.WriteDatagram(data, addr)
		if lastErr == nil {
			sentAddr = addr
			break
		}
		t.RecordAddrFailure(peerID, addr)
		t.logEvent(event, lastErr, start)
	}
	if sentAddr != nil {
		t.peerMu.Lock()
		sent := &t.ensurePeer(peerID).sent
		sent.last = sentAddr.String()
		if message.Type == MessagePing {
			sent.ping = sent.last
		}
		t.peerMu.Unlock()
		t.logEvent(event, nil, start)
		return nil
	}
	return lastErr
}

// sendAddrsFor returns the candidate addresses for a peer ordered by
// reachability state. Recent failures override older successes; otherwise the
// discovery order is preserved. UDP write success alone is not reachability.
func (t *UDPTransport) sendAddrsFor(peerID string) []*net.UDPAddr {
	if t == nil || peerID == "" {
		return nil
	}

	var outbound, observed []*net.UDPAddr
	var preferObservedFirst bool

	t.peerMu.RLock()
	peer := t.peer(peerID)
	outbound = appendUDPAddrCopies(nil, peer.remembered)
	outbound = appendUDPAddrCopies(outbound, peer.outbound...)
	if obs := t.activeObservedPath(peerID); len(obs.Paths) > 0 {
		for _, path := range obs.Paths {
			observed = append(observed, path.Addr)
		}
		preferObservedFirst = obs.PreferFirst
	}
	var recentInbound *net.UDPAddr
	if path := peer.recent; path.Addr != nil && (path.Until.IsZero() || t.now().Before(path.Until)) {
		copied := *path.Addr
		recentInbound = &copied
	}
	t.peerMu.RUnlock()

	// A recently accepted packet is the strongest live reachability signal for
	// an active session, especially when the peer is behind NAT. Keep it ahead
	// of configured and checkpoint-derived candidates for a bounded period.
	addrs := appendUDPAddrCopies(nil, recentInbound)
	if preferObservedFirst {
		addrs = appendUDPAddrCopies(addrs, observed...)
		addrs = appendUDPAddrCopies(addrs, outbound...)
	} else {
		addrs = appendUDPAddrCopies(addrs, outbound...)
		addrs = appendUDPAddrCopies(addrs, observed...)
	}
	if len(addrs) == 0 {
		return nil
	}

	now := t.now()
	sort.SliceStable(addrs, func(i, j int) bool {
		return addrSendRank(addrs[i], peerID, t, now) < addrSendRank(addrs[j], peerID, t, now)
	})

	return addrs
}

func addrSendRank(addr *net.UDPAddr, peerID string, t *UDPTransport, now time.Time) int {
	state := t.getAddrState(peerID, addr.String())
	if state == nil {
		return 1
	}
	if !state.BackoffUntil.IsZero() && now.Before(state.BackoffUntil) {
		return 3
	}
	if state.FailureCount > 0 && now.Sub(state.LastFailure) < addrSuccessResetAfter {
		return 2
	}
	if !state.LastSuccess.IsZero() && now.Sub(state.LastSuccess) < addrSuccessResetAfter {
		return 0
	}
	return 1
}

func (t *UDPTransport) Receive() (*Packet, error) {
	start := t.now()
	buf := make([]byte, t.maxMessageBytes+1)
	n, addr, err := t.datagram.ReadDatagram(buf)
	event := Event{Direction: "recv", Addr: udpAddrString(addr), Bytes: n}
	// Windows can return both the filled buffer and WSAEMSGSIZE for an
	// oversized datagram. The extra byte proves it exceeds our wire budget.
	if n > t.maxMessageBytes {
		t.logEvent(event, ErrMessageTooLarge, start)
		return nil, ErrMessageTooLarge
	}
	if err != nil {
		// Read deadlines are used by callers to poll for context cancellation
		// and timers; timeouts are routine and should not pollute debug logs.
		if !isNetworkTimeout(err) {
			t.logEvent(Event{Direction: "recv", Addr: udpAddrString(addr)}, err, start)
		}
		return nil, err
	}
	message, err := UnmarshalMessage(buf[:n])
	if err != nil {
		t.logEvent(event, err, start)
		return nil, err
	}
	event.PeerID = message.PeerID
	event.Type = message.Type
	event.Zones, event.Records = MessageObjectCounts(message)
	if err := t.validatePeer(message.PeerID); err != nil {
		t.logEvent(event, err, start)
		return nil, err
	}
	if t.quotas != nil {
		if err := t.quotas.Allow(message.PeerID, int64(n), objectCost(message), t.now()); err != nil {
			t.logEvent(event, err, start)
			return nil, err
		}
	}
	if err := t.replay.Check(message.PeerID, message.Nonce, message.Timestamp, t.now()); err != nil {
		t.logEvent(event, err, start)
		return nil, err
	}
	t.peerMu.Lock()
	copied := *addr
	t.ensurePeer(message.PeerID).recent = recentInboundPath{
		Addr:  &copied,
		Until: t.now().Add(recentInboundPathTTL),
	}
	t.peerMu.Unlock()
	t.RecordAddrSuccess(message.PeerID, addr)
	t.logEvent(event, nil, start)
	return &Packet{Message: message, Addr: addr, Bytes: n}, nil
}

// validatePeer only checks whether the peer_id is known.
// Address binding has been removed; identity is established by upper-layer
// cryptographic verification (VerifyChain / VerifyRecord).
func (t *UDPTransport) validatePeer(peerID string) error {
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	if !t.peer(peerID).known {
		return ErrUnknownPeer
	}
	return nil
}

func (t *UDPTransport) logEvent(event Event, err error, start time.Time) {
	if err != nil {
		var quotaErr *QuotaExceededError
		if errors.As(err, &quotaErr) {
			quotaErr.Direction = event.Direction
			quotaErr.MessageType = event.Type
		}
	}
	if t == nil || t.log == nil {
		return
	}
	event.Duration = t.now().Sub(start)
	if err != nil {
		event.Error = err.Error()
		event.Reason = RejectReason(err)
		ApplyQuotaDiagnostics(&event, err)
	}
	t.log(event)
}

func ApplyQuotaDiagnostics(event *Event, err error) {
	if event == nil || err == nil {
		return
	}
	var quotaErr *QuotaExceededError
	if !errors.As(err, &quotaErr) || quotaErr == nil {
		return
	}
	event.QuotaRequestedBytes = quotaErr.RequestedBytes
	event.QuotaRequestedObjects = quotaErr.RequestedObjects
	event.QuotaAvailableBytes = quotaErr.AvailableBytes
	event.QuotaAvailableObjects = quotaErr.AvailableObjects
	event.QuotaByteRate = quotaErr.ByteRate
	event.QuotaByteBurst = quotaErr.ByteBurst
	event.QuotaObjectRate = quotaErr.ObjectRate
	event.QuotaObjectBurst = quotaErr.ObjectBurst
	event.QuotaLastRefillUnixNano = quotaErr.LastRefillUnixNano
}

// isNetworkTimeout reports whether err is a network timeout from a
// SetReadDeadline/SetWriteDeadline expiry.
func isNetworkTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func udpAddrString(addr *net.UDPAddr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

func RejectReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrUnknownPeer):
		return "unknown_peer"
	case errors.Is(err, ErrAddrMismatch):
		return "addr_mismatch"
	case errors.Is(err, ErrMessageTooLarge):
		return "message_too_large"
	case errors.Is(err, ErrQuotaExceeded):
		return "quota"
	case errors.Is(err, ErrChunkSendCacheFull):
		return "resource_limited"
	case strings.Contains(err.Error(), "replay"):
		return "replay"
	case strings.Contains(err.Error(), "unsupported gossip wire version"):
		return "unsupported_wire_version"
	case errors.Is(err, ErrUnsupportedCodec):
		return "unsupported_codec"
	default:
		return "invalid_message"
	}
}

func MessageObjectCounts(message *Message) (zones int, records int) {
	switch {
	case message == nil:
		return 0, 0
	case message.Ping != nil:
		return 0, 0
	case message.Pong != nil:
		return 0, 0
	case message.FetchZone != nil:
		return 1, 0
	case message.FetchCatalogPage != nil:
		return 1, 0
	case message.CatalogPage != nil:
		return len(message.CatalogPage.Entries), 0
	case message.ObjectChunk != nil:
		return 1, 0
	case message.ObjectChunkNACK != nil:
		return 0, 0
	default:
		return 0, 0
	}
}

func objectCost(message *Message) int64 {
	switch {
	case message == nil:
		return 0
	case message.Ping != nil:
		return 0
	case message.Pong != nil:
		return 0
	case message.FetchCatalogPage != nil:
		return 1
	case message.CatalogPage != nil:
		return int64(len(message.CatalogPage.Entries))
	case message.ObjectChunk != nil:
		return 1
	case message.ObjectChunkNACK != nil:
		// This is one bounded repair request. The actual retransmitted chunks
		// consume their own quota on the shared send/receive bucket.
		return 1
	case message.FetchZone != nil:
		return 1
	default:
		return 1
	}
}

// PeerAddr returns the preferred (first) outbound address for a peer.
func (t *UDPTransport) PeerAddr(peerID string) *net.UDPAddr {
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	addrs := t.peer(peerID).outbound
	if len(addrs) == 0 {
		return nil
	}
	copied := *addrs[0]
	return &copied
}

// SetObservedPeerAddr stores a verified, short-lived inbound UDP path for a
// peer. It does not change the inbound allowlist and is intended for NAT
// mappings observed after upper-layer verification.
func (t *UDPTransport) SetObservedPeerAddr(peerID string, addr *net.UDPAddr, until time.Time, preferFirst bool) {
	t.SetObservedPeerPaths(peerID, []ObservedPath{{Addr: addr, Until: until}}, preferFirst)
}

// SetObservedPeerPaths stores verified short-lived inbound UDP paths for a
// peer. The first path is preferred; later paths are grace fallbacks retained
// across NAT rebinding or public-address changes.
func (t *UDPTransport) SetObservedPeerPaths(peerID string, paths []ObservedPath, preferFirst bool) {
	if t == nil || peerID == "" {
		return
	}
	filtered := make([]ObservedPath, 0, len(paths))
	now := t.now()
	for _, path := range paths {
		if path.Addr == nil || (!path.Until.IsZero() && !now.Before(path.Until)) {
			continue
		}
		copied := *path.Addr
		filtered = append(filtered, ObservedPath{Addr: &copied, Until: path.Until})
	}
	if len(filtered) == 0 {
		return
	}
	t.peerMu.Lock()
	t.ensurePeer(peerID).observed = observedPath{Paths: filtered, PreferFirst: preferFirst}
	t.peerMu.Unlock()
}

func (t *UDPTransport) RemoveObservedPeerAddr(peerID string) {
	if t == nil || peerID == "" {
		return
	}
	t.peerMu.Lock()
	if peer := t.peer(peerID); peer != &emptyUDPPeer {
		peer.observed = observedPath{}
	}
	t.peerMu.Unlock()
}

func (t *UDPTransport) ObservedPeerAddr(peerID string) *net.UDPAddr {
	if t == nil || peerID == "" {
		return nil
	}
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	observed := t.activeObservedPath(peerID)
	if len(observed.Paths) == 0 || observed.Paths[0].Addr == nil {
		return nil
	}
	copied := *observed.Paths[0].Addr
	return &copied
}

// ObservedPeerAddrs returns the active observed paths for a peer in send order.
func (t *UDPTransport) ObservedPeerAddrs(peerID string) []*net.UDPAddr {
	if t == nil || peerID == "" {
		return nil
	}
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	observed := t.activeObservedPath(peerID)
	out := make([]*net.UDPAddr, 0, len(observed.Paths))
	for _, path := range observed.Paths {
		out = appendUDPAddrCopies(out, path.Addr)
	}
	return out
}

func (t *UDPTransport) activeObservedPath(peerID string) observedPath {
	observed := t.peer(peerID).observed
	if len(observed.Paths) == 0 {
		return observedPath{}
	}
	now := t.now()
	active := observedPath{PreferFirst: observed.PreferFirst}
	for _, path := range observed.Paths {
		if path.Addr == nil || (!path.Until.IsZero() && !now.Before(path.Until)) {
			continue
		}
		copied := *path.Addr
		active.Paths = append(active.Paths, ObservedPath{Addr: &copied, Until: path.Until})
	}
	return active
}

// AddKnownPeerID adds a peer ID to the inbound allowlist without
// registering any outbound address. Used for zone-identity-based admission.
func (t *UDPTransport) AddKnownPeerID(peerID string) {
	t.peerMu.Lock()
	t.ensurePeer(peerID).known = true
	t.peerMu.Unlock()
}

// AddPeer registers a peer and adds a candidate if it is new.
func (t *UDPTransport) AddPeer(peerID string, addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	peer := t.ensurePeer(peerID)
	peer.known = true
	for _, existing := range peer.outbound {
		if existing.IP.Equal(addr.IP) && existing.Port == addr.Port {
			return
		}
	}
	copied := *addr
	peer.outbound = append(peer.outbound, &copied)
}

func (t *UDPTransport) SetPeerAddrs(peerID string, addrs []*net.UDPAddr) {
	if len(addrs) == 0 {
		return
	}
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	peer := t.ensurePeer(peerID)
	peer.known = true
	peer.outbound = nil
	for _, addr := range addrs {
		if addr != nil {
			copied := *addr
			peer.outbound = append(peer.outbound, &copied)
		}
	}
}

func (t *UDPTransport) SetRememberedPeerAddr(peerID string, addr *net.UDPAddr) {
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	if addr != nil {
		t.ensurePeer(peerID).remembered = net.UDPAddrFromAddrPort(addr.AddrPort())
	} else if peer := t.peer(peerID); peer != &emptyUDPPeer {
		peer.remembered = nil
	}
}

func (t *UDPTransport) HasRememberedPeerAddr(peerID string) bool {
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	return t.peer(peerID).remembered != nil
}

func (t *UDPTransport) ReplaceDiscoveryAddrs(outbound map[string][]*net.UDPAddr, remembered map[string]*net.UDPAddr) {
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	if t.peers != nil {
		for _, peer := range t.peers.UDPPeers() {
			peer.outbound, peer.remembered = nil, nil
		}
	}
	for id, addrs := range outbound {
		t.ensurePeer(id).outbound = appendUDPAddrCopies(nil, addrs...)
	}
	for id, addr := range remembered {
		t.ensurePeer(id).remembered = net.UDPAddrFromAddrPort(addr.AddrPort())
	}
}

func (t *UDPTransport) RemovePeer(peerID string) {
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	if t.peers != nil {
		t.peers.SetUDPPeer(peerID, nil)
	}
}

// SetPeers initializes the allowlist and candidate addresses from bootstrap.
func (t *UDPTransport) SetPeers(peers map[string]*net.UDPAddr) {
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	if t.peers != nil {
		for _, peer := range t.peers.UDPPeers() {
			peer.known, peer.outbound, peer.remembered = false, nil, nil
		}
	}
	for id, addr := range peers {
		peer := t.ensurePeer(id)
		peer.known = true
		if addr != nil {
			copied := *addr
			peer.outbound = []*net.UDPAddr{&copied}
		}
	}
}

func (t *UDPTransport) KnownPeerIDs() []string {
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	if t.peers == nil {
		return nil
	}
	var out []string
	for id, peer := range t.peers.UDPPeers() {
		if peer.known {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// LastSendAddr returns the address that was most recently written
// successfully for the peer. It is used by the upper layer to mark an address
// as failing when no response is received.
func (t *UDPTransport) LastSendAddr(peerID string) *net.UDPAddr {
	if t == nil || peerID == "" {
		return nil
	}
	t.peerMu.RLock()
	addrStr := t.peer(peerID).sent.last
	t.peerMu.RUnlock()
	return sentUDPAddr(addrStr)
}

// LastPingAddr is the address actually used for the current summary probe.
func (t *UDPTransport) LastPingAddr(peerID string) *net.UDPAddr {
	t.peerMu.RLock()
	addrStr := t.peer(peerID).sent.ping
	t.peerMu.RUnlock()
	return sentUDPAddr(addrStr)
}

func sentUDPAddr(addrStr string) *net.UDPAddr {
	if addrStr == "" {
		return nil
	}
	addr, err := netip.ParseAddrPort(addrStr)
	if err != nil {
		return nil
	}
	return net.UDPAddrFromAddrPort(addr)
}

func (t *UDPTransport) now() time.Time {
	if t != nil && t.clock != nil {
		return t.clock()
	}
	return time.Now()
}

func (t *UDPTransport) getAddrState(peerID, addr string) *addrState {
	if t == nil {
		return nil
	}
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	state := t.peer(peerID).addresses[addr]
	if state == nil {
		return nil
	}
	copyState := *state
	return &copyState
}

func (peer *UDPPeer) address(addr string) *addrState {
	if peer.addresses == nil {
		peer.addresses = make(map[string]*addrState)
	}
	state := peer.addresses[addr]
	if state == nil {
		state = &addrState{}
		peer.addresses[addr] = state
	}
	return state
}

func (t *UDPTransport) recordAddrAttempt(peerID, addr string) {
	if t == nil || peerID == "" || addr == "" {
		return
	}
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	state := t.ensurePeer(peerID).address(addr)
	state.LastAttempt = t.now()
}

// RecordAddrSuccess marks an address as recently reachable for a peer.
func (t *UDPTransport) RecordAddrSuccess(peerID string, addr *net.UDPAddr) {
	if t == nil || peerID == "" || addr == nil {
		return
	}
	addrStr := addr.String()
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	state := t.ensurePeer(peerID).address(addrStr)
	now := t.now()
	state.SuccessCount++
	state.LastSuccess = now
	state.FailureCount = 0
	state.BackoffUntil = time.Time{}
}

// RecordAddrFailure marks an address as failing for a peer. After repeated
// failures the address enters a short backoff and is deprioritized by Send.
func (t *UDPTransport) RecordAddrFailure(peerID string, addr *net.UDPAddr) {
	if t == nil || peerID == "" || addr == nil {
		return
	}
	addrStr := addr.String()
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	state := t.ensurePeer(peerID).address(addrStr)
	now := t.now()
	state.FailureCount++
	state.LastFailure = now
	if state.FailureCount >= addrFailureBackoffThreshold {
		backoff := min(addrFailureBackoffBase*time.Duration(1<<minInt(state.FailureCount-addrFailureBackoffThreshold, 6)), addrFailureBackoffMax)
		state.BackoffUntil = now.Add(backoff)
	}
}

// AddrFailureCount returns the number of consecutive failures recorded for a
// peer address.
func (t *UDPTransport) AddrFailureCount(peerID string, addr *net.UDPAddr) int {
	state := t.getAddrState(peerID, addrString(addr))
	if state == nil {
		return 0
	}
	return state.FailureCount
}

// AddrQuality is a read-only snapshot of the transport's reachability state
// for a single peer address.
type AddrQuality struct {
	SuccessCount int
	FailureCount int
	LastSuccess  time.Time
	LastFailure  time.Time
	BackoffUntil time.Time
	LastAttempt  time.Time
}

// PeerAddrStates returns a snapshot of all known address reachability states
// for a peer. The map keys are the address strings returned by net.UDPAddr.String.
func (t *UDPTransport) PeerAddrStates(peerID string) map[string]AddrQuality {
	if t == nil {
		return nil
	}
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	pm := t.peer(peerID).addresses
	if len(pm) == 0 {
		return nil
	}
	out := make(map[string]AddrQuality, len(pm))
	for addr, s := range pm {
		if s == nil {
			continue
		}
		out[addr] = AddrQuality{
			SuccessCount: s.SuccessCount,
			FailureCount: s.FailureCount,
			LastSuccess:  s.LastSuccess,
			LastFailure:  s.LastFailure,
			BackoffUntil: s.BackoffUntil,
			LastAttempt:  s.LastAttempt,
		}
	}
	return out
}

func addrString(addr *net.UDPAddr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func appendUDPAddrCopies(addrs []*net.UDPAddr, more ...*net.UDPAddr) []*net.UDPAddr {
	for _, addr := range more {
		if addr == nil {
			continue
		}
		duplicate := false
		for _, existing := range addrs {
			if existing != nil && existing.IP.Equal(addr.IP) && existing.Port == addr.Port {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		copied := *addr
		addrs = append(addrs, &copied)
	}
	return addrs
}

func randomNonce() (uint64, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, err
	}
	nonce := binary.BigEndian.Uint64(buf[:])
	if nonce == 0 {
		nonce = 1
	}
	return nonce, nil
}
