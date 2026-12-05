package proxyclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	"github.com/HiggsNet/photon/pkg/core/host"
	"github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
)

const (
	syncAttemptTimeout = 2 * time.Minute
	bootstrapDNSBudget = 5 * time.Second
)

// SyncResult describes the verified state after a round, including any
// snapshots committed before a later network failure.
type SyncResult struct {
	Revision  state.VerifiedRevision
	Changed   bool
	Bootstrap zone.ZonePath
	Admission gossip.AdmissionDiagnosis
}

// Sync exchanges native Gossip state, renews a published client identity
// when due, and stops the transport when the round finishes.
func (client *Client) Sync(ctx context.Context) (result SyncResult, err error) {
	ctx, finish, err := client.beginRound(ctx)
	if err != nil {
		return result, err
	}
	defer finish()
	before := client.store.VerifiedRevision()
	defer func() {
		view := client.store.ReadView()
		defer clear(view.State.IdentityPrivateKey)
		result.Revision = view.Revision
		result.Changed = view.Revision != before
		result.Admission = gossip.DiagnoseAutoJoinAdmission(view.State, view.Gossip, client.bootstrapIDs, time.Now())
		if result.Changed && client.ctx.Err() == nil {
			err = errors.Join(err, client.proxy.Refresh(client.ctx))
		}
	}()

	result.Bootstrap, err = client.runWithBootstrap(ctx, func(round *gossipRound) error {
		if err := round.sync(round.peerID); err != nil {
			return err
		}
		return client.renewIdentity(round)
	})
	return result, err
}

func (client *Client) beginRound(ctx context.Context) (context.Context, func(), error) {
	select {
	case client.active <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-client.ctx.Done():
		return nil, nil, ErrClosed
	}
	if client.ctx.Err() != nil {
		<-client.active
		return nil, nil, ErrClosed
	}
	round, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(client.ctx, cancel)
	return round, func() {
		stop()
		cancel()
		<-client.active
	}, nil
}

func (client *Client) resolveBootstrap(ctx context.Context, target bootstrapTarget) ([]netip.AddrPort, error) {
	address, err := netip.ParseAddr(target.host)
	if err == nil && !address.IsUnspecified() {
		return []netip.AddrPort{netip.AddrPortFrom(address.Unmap(), target.port)}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, bootstrapDNSBudget)
	defer cancel()
	addresses, err := client.config.LookupNetIP(ctx, "ip", target.host)
	if err != nil {
		return nil, fmt.Errorf("resolve Photon bootstrap %s: %w", target.host, err)
	}
	result := make([]netip.AddrPort, 0, len(addresses))
	seen := make(map[netip.Addr]bool, len(addresses))
	for _, address := range addresses {
		address = address.Unmap()
		if address.IsValid() && !address.IsUnspecified() && !seen[address] {
			seen[address] = true
			result = append(result, netip.AddrPortFrom(address, target.port))
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("Photon bootstrap %s has no usable address", target.host)
	}
	return result, nil
}

func (client *Client) runWithBootstrap(ctx context.Context, run func(*gossipRound) error) (zone.ZonePath, error) {
	var errs []error
	for i, target := range client.bootstraps {
		if err := ctx.Err(); err != nil {
			return "", errors.Join(append(errs, err)...)
		}
		now := time.Now()
		if client.store.IsZoneRevoked(client.config.Zone, now) {
			return "", zone.ErrZoneRevoked
		}
		if client.store.IsZoneRevoked(target.peer, now) {
			errs = append(errs, fmt.Errorf("bootstrap %s: %w", target.peer, zone.ErrZoneRevoked))
			continue
		}
		addresses, err := client.resolveBootstrap(ctx, target)
		if err != nil {
			errs = append(errs, fmt.Errorf("bootstrap %s: %w", target.peer, err))
			continue
		}
		for j, address := range addresses {
			budget := syncAttemptTimeout
			if deadline, ok := ctx.Deadline(); ok {
				remaining := len(addresses) - j + len(client.bootstraps) - i - 1
				budget = min(budget, time.Until(deadline)/time.Duration(remaining))
			}
			attempt, cancel := context.WithTimeout(ctx, budget)
			err = client.runAt(attempt, target.peer, address, run)
			cancel()
			if err == nil {
				return target.peer, nil
			}
			errs = append(errs, fmt.Errorf("bootstrap %s at %s: %w", target.peer, address, err))
			if ctx.Err() != nil || errors.Is(err, zone.ErrZoneRevoked) {
				break
			}
		}
	}
	return "", errors.Join(errs...)
}

func (client *Client) runAt(ctx context.Context, peer zone.ZonePath, address netip.AddrPort, run func(*gossipRound) error) error {
	peerID := peer.String()
	bootstrap := map[string]*net.UDPAddr{peerID: net.UDPAddrFromAddrPort(address)}

	// An unconnected dual-stack socket can respond to requests as well as send
	// summaries. The TCP session is outbound-only at the socket level.
	packet, err := client.config.ListenPacket(ctx, "udp", ":0")
	if err != nil {
		return fmt.Errorf("open Gossip UDP socket: %w", err)
	}
	defer packet.Close()
	local, ok := packet.LocalAddr().(*net.UDPAddr)
	if !ok {
		return errors.New("Gossip packet socket does not have a UDP local address")
	}
	transport, err := gossip.NewUDPTransport(gossip.UDPConfig{
		PeerID: client.config.Zone.String(), KnownPeers: bootstrap,
	}, udpDatagram{PacketConn: packet, local: local})
	if err != nil {
		return err
	}
	driver := host.NewGossipDriver(nil, 0, client.store, host.GossipDriverConfig{
		PeerID: client.config.Zone.String(), Limits: state.DefaultSyncLimits(),
		Discovery: host.GossipDiscoveryConfig{Bootstrap: bootstrap},
	})
	defer driver.Stop()

	dialTCP := func(ctx context.Context, address string) (net.Conn, error) {
		return client.config.DialContext(ctx, "tcp", address)
	}
	if err := driver.StartTCP(ctx, host.TCPConfig{
		Dial: dialTCP, Short: host.TCPClientConfig{Client: host.ShortTCPClient{Dial: dialTCP}, PaceQuota: true},
	}); err != nil {
		return err
	}
	if err := driver.BindUDP(transport); err != nil {
		return err
	}
	if err := driver.RefreshGossipDiscovery(time.Now()); err != nil {
		return err
	}
	receiveErrors := make(chan error, 1)
	if err := driver.StartUDP(ctx, transport, func(err error) {
		select {
		case receiveErrors <- err:
		default:
		}
	}); err != nil {
		return err
	}
	return run(&gossipRound{ctx: ctx, peerID: peerID, driver: driver, receiveErrors: receiveErrors})
}

type gossipRound struct {
	ctx           context.Context
	peerID        string
	driver        *host.GossipDriver
	receiveErrors <-chan error
}

func (round *gossipRound) sync(peerID string) error {
	if err := round.driver.StartGossipSession(peerID, "proxy_client_sync"); err != nil {
		return err
	}
	session := round.driver.Gossip.Session(peerID)
	if session == nil {
		return errors.New("Gossip did not start a bootstrap session")
	}
	for !session.Done() {
		if _, err := round.handleNext(nil); err != nil {
			return err
		}
		if !session.Done() && round.driver.Gossip.Session(peerID) != session {
			return zone.ErrZoneRevoked
		}
	}
	return session.LastError()
}

// handleNext advances the single Gossip event owner while an optional
// external operation (such as confirmation of a published record) runs.
func (round *gossipRound) handleNext(done <-chan error) (bool, error) {
	var event host.Event
	select {
	case <-round.ctx.Done():
		return true, round.ctx.Err()
	case err := <-round.receiveErrors:
		return true, err
	case err := <-done:
		return true, err
	case event = <-round.driver.Events():
	case event = <-round.driver.Completions():
	case event = <-round.driver.Continuations():
	}
	_, err := round.driver.HandleGossipHostEvent(round.ctx, event, time.Now())
	return false, err
}

type udpDatagram struct {
	net.PacketConn
	local *net.UDPAddr
}

func (socket udpDatagram) LocalAddr() *net.UDPAddr { return socket.local }

func (socket udpDatagram) ReadDatagram(buffer []byte) (int, *net.UDPAddr, error) {
	n, source, err := socket.ReadFrom(buffer)
	if err != nil {
		return 0, nil, err
	}
	address, ok := source.(*net.UDPAddr)
	if !ok {
		return 0, nil, errors.New("Gossip packet does not have a UDP source address")
	}
	return n, address, nil
}

func (socket udpDatagram) WriteDatagram(payload []byte, address *net.UDPAddr) (int, error) {
	return socket.WriteTo(payload, address)
}
