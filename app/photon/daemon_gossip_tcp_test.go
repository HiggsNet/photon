package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HiggsNet/photon/internal/photonlinux"
	"github.com/HiggsNet/photon/pkg/core/gossip"
	corehost "github.com/HiggsNet/photon/pkg/core/host"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
	photoncrypto "github.com/HiggsNet/photon/pkg/crypto"
)

func TestPersistentGossipPullBootstrapAndOneWayDial(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	verifiedA, configA, verifiedB, configB := buildTestABVerifiedStates(t)
	const catalogBudget = 180
	// A knows only its own key, the root pin and the bootstrap address.
	root := verifiedB.Network.Zones[zone.RootZone]
	root.Authority = photoncrypto.ConfiguredRootAuthority(root.Authority.Keys[0].Key)
	pending, err := corestate.NewPendingIdentity(verifiedA.ManagedZone, root.Authority.Keys[0].Key, verifiedA.IdentityPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	verifiedA = pending.Verified
	parent := verifiedA.ManagedZone.Parent()
	grant, err := corestate.Snapshot(verifiedB.Network, parent)
	if err != nil {
		t.Fatal(err)
	}
	delete(verifiedB.Network.Zones[parent].Delegations, verifiedA.ManagedZone)

	listen := func(cfg *appConfig) (*gossip.UDPTransport, *catalogTestDatagram) {
		t.Helper()
		datagram, err := photonlinux.ListenGossipDatagram(cfg.ListenAddr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = datagram.Close() })
		guard := &catalogTestDatagram{DatagramIO: datagram}
		transport, err := gossip.NewUDPTransport(gossip.UDPConfig{PeerID: cfg.PeerID, MaxMessageBytes: catalogBudget}, guard)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ListenAddr = transport.LocalAddr().String()
		return transport, guard
	}
	transportA, guardA := listen(configA)
	transportB, guardB := listen(configB)
	guardA.blockCatalog.Store(true)
	guardB.blockCatalog.Store(true)
	configA.Bootstrap = []syncConfigPeer{{ID: configB.PeerID, Addr: configB.ListenAddr}}
	transportA.SetPeers(map[string]*net.UDPAddr{configB.PeerID: transportB.LocalAddr()})
	transportB.SetPeers(map[string]*net.UDPAddr{configA.PeerID: transportA.LocalAddr()})

	a := newTestDaemonFromOwners(&testApp{Clock: time.Now}, verifiedA, nil, &photonlinux.LinuxState{}, configA, time.Second)
	b := newTestDaemonFromOwners(&testApp{Clock: time.Now}, verifiedB, nil, &photonlinux.LinuxState{}, configB, time.Second)
	defer a.Close()
	defer b.Close()
	setTestGossipTransport(t, a, transportA)
	setTestGossipTransport(t, b, transportB)
	transportB.AddKnownPeerID(configA.PeerID)

	if err := startGossipTCP(ctx, b); err != nil {
		t.Fatal(err)
	}
	// Deliberately omit A's TCP listener. This models an outbound-only NAT host.
	dials := make(chan net.Conn, 4)
	short := &unavailableShortPull{}
	var dialCount atomic.Int32
	if err := a.gossipDriver.StartTCP(ctx, corehost.TCPConfig{Short: corehost.TCPClientConfig{Client: short}, Dial: func(ctx context.Context, addr string) (net.Conn, error) {
		if dialCount.Add(1) <= 2 {
			// UDP RTT is local, but TLS takes longer than a UDP catalog-page timeout.
			timer := time.NewTimer(2 * gossip.MinCatalogPageTimeout)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err == nil {
			select {
			case dials <- conn:
			case <-ctx.Done():
				_ = conn.Close()
				return nil, ctx.Err()
			}
		}
		return conn, err
	}}); err != nil {
		t.Fatal(err)
	}
	drivers := []*Daemon{a, b}
	transports := []*gossip.UDPTransport{transportA, transportB}
	waitFor := func(label string, ready func() bool) {
		t.Helper()
		for !ready() {
			if err := pumpEventLoopSync(ctx, drivers, transports); err != nil {
				checkpoint := a.State.Common.PeerCheckpoints([]string{configB.PeerID})[configB.PeerID]
				t.Fatalf("%s: %v, PING=%d PONG=%d dials=%d last failure=%v, A=%+v, B=%+v", label, err,
					guardA.pings.Load(), guardB.pongs.Load(), dialCount.Load(), checkpoint.LastFailure,
					a.gossipDriver.GossipTCPPeers(), b.gossipDriver.GossipTCPPeers())
			}
		}
	}
	waitFor("pending authorization", func() bool {
		return a.gossipDriver.GossipTCPPeers()[configB.PeerID].Outbound.State == "waiting_for_local_authorization"
	})
	select {
	case <-dials:
		t.Fatal("pending node dialed an authenticated transport")
	default:
	}
	if err := a.handleSyncTimerEvent(ctx, true); err != nil {
		t.Fatal(err)
	}
	waitFor("bootstrap rejects a peer whose delegation has not arrived", func() bool {
		checkpoint := a.State.Common.PeerCheckpoints([]string{configB.PeerID})[configB.PeerID]
		return checkpoint.LastFailure != nil && strings.Contains(checkpoint.LastFailure.Message, "auto-join")
	})
	if guardB.pongs.Load() == 0 || dialCount.Load() == 0 || !gossip.AutoJoinPending(a.State.Common.ReadView().State) || short.attempts.Load() != 0 {
		t.Fatal("a reachable bootstrap without the grant must leave the client pending without trying short TCP")
	}
	if result, err := b.State.Common.ApplyRemoteBatch(ctx, "parent", []corestate.RemoteSnapshot{
		{Snapshot: grant, Limits: corestate.DefaultSyncLimits()},
	}, time.Now()); err != nil || !result.Committed {
		t.Fatalf("installing signed delegation on bootstrap: result=%+v err=%v", result, err)
	}

	const bootstrapRecord = "bootstrap-test"
	bootstrapValue := bytes.Repeat([]byte("b"), 64<<10)
	if _, err := b.State.Common.ApplyLocalIntent(ctx, corestate.PutRecordIntent{
		Zone: verifiedB.ManagedZone, Key: bootstrapRecord, Type: "policy.string", Value: bootstrapValue,
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	page, err := gossip.CatalogPageForDigests(b.State.Common.ReadCatalog().Digests, "", catalogBudget, configB.PeerID)
	if err != nil || page.NextCursor == "" {
		t.Fatalf("expected the test catalog to need several pages: page=%+v err=%v", page, err)
	}
	if err := a.handleSyncTimerEvent(ctx, true); err != nil {
		t.Fatal(err)
	}
	waitFor("bootstrap through TLS catalog and snapshot pulls", func() bool {
		state := a.State.Common.ReadView().State
		bootstrap := state.Network.Zones[verifiedB.ManagedZone]
		return !gossip.AutoJoinPending(state) && bootstrap != nil && bootstrap.Records[bootstrapRecord] != nil &&
			bytes.Equal(bootstrap.Records[bootstrapRecord].Value, bootstrapValue)
	})
	stats := a.gossipDriver.Observability.Snapshots(time.Now())[configB.PeerID].ObjectPullStats
	if stats == nil || stats.LastTransport != "tcp-long-bootstrap" || stats.LastBytes < len(bootstrapValue) {
		t.Fatalf("bootstrap snapshot did not use the TLS connection: %+v", stats)
	}
	if short.attempts.Load() != 0 || guardA.catalogAttempts.Load() != 0 || guardA.pings.Load() == 0 || guardB.pongs.Load() == 0 {
		t.Fatalf("unexpected auto-join traffic: short TCP=%d UDP catalog=%d PING=%d PONG=%d",
			short.attempts.Load(), guardA.catalogAttempts.Load(), guardA.pings.Load(), guardB.pongs.Load())
	}
	nextDial := func() net.Conn {
		t.Helper()
		select {
		case conn := <-dials:
			return conn
		case <-ctx.Done():
			t.Fatalf("missing dial: A=%+v B=%+v", a.gossipDriver.GossipTCPPeers(), b.gossipDriver.GossipTCPPeers())
			return nil
		}
	}
	connected := func() bool {
		pathsA := a.gossipDriver.GossipTCPPeers()[configB.PeerID]
		pathsB := b.gossipDriver.GossipTCPPeers()[configA.PeerID]
		return pathsA.Outbound.State == "connected" && pathsA.Inbound.State == "disconnected" &&
			pathsB.Inbound.State == "connected" && pathsB.Outbound.State != "connected"
	}
	_ = nextDial() // First attempt was rejected before the grant arrived.
	_ = nextDial() // Bootstrap TLS belongs to the completed sync round.
	initialConn := nextDial()
	waitFor("single authenticated connection", connected)
	waitFor("bootstrap sync rounds to drain", func() bool {
		return !a.gossipDriver.Gossip.HasActiveSession(configB.PeerID) && !b.gossipDriver.Gossip.HasActiveSession(configA.PeerID)
	})
	guardB.catalogAttempts.Store(0)

	// After bootstrap, drop any UDP catalog traffic while leaving PING/PONG
	// available. Convergence must use TCP for both directory pages and objects.
	put := func(d *Daemon, key, value string) {
		t.Helper()
		_, err := d.State.Common.ApplyLocalIntent(ctx, corestate.PutRecordIntent{
			Zone: d.State.Common.ReadView().State.ManagedZone, Key: key, Type: "policy.string", Value: []byte(value),
		}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
	}
	received := func(d, owner *Daemon, key, value, transport string) bool {
		view := d.State.Common.ReadView()
		peer := owner.State.Common.ReadView().State.ManagedZone
		zs := view.State.Network.Zones[peer]
		if zs == nil || zs.Records[key] == nil || !bytes.Equal(zs.Records[key].Value, []byte(value)) {
			return false
		}
		stats := d.gossipDriver.Observability.Snapshots(time.Now())[peer.String()].ObjectPullStats
		return stats != nil && stats.LastTransport == transport
	}
	valueA, valueB := strings.Repeat("a", 4096), strings.Repeat("b", 4096)
	put(a, "persistent-test", valueA)
	put(b, "persistent-test", valueB)
	for _, service := range drivers {
		if err := service.handleSyncTimerEvent(ctx, true); err != nil {
			t.Fatal(err)
		}
	}
	waitFor("two-way pull on the original connection", func() bool {
		return received(a, b, "persistent-test", valueB, "tcp-long-outbound") &&
			received(b, a, "persistent-test", valueA, "tcp-long-inbound")
	})

	revisionA, revisionB := a.State.Common.VerifiedRevision(), b.State.Common.VerifiedRevision()
	_ = initialConn.Close()
	replacement := nextDial()
	waitFor("reconnected without a state commit", func() bool {
		return connected() && a.gossipDriver.GossipTCPPeers()[configB.PeerID].Outbound.Local == replacement.LocalAddr().String()
	})
	if a.State.Common.VerifiedRevision() != revisionA || b.State.Common.VerifiedRevision() != revisionB {
		t.Fatal("reconnecting changed the verified revision")
	}
	put(a, "after-reconnect", valueA)
	if err := a.handleSyncTimerEvent(ctx, true); err != nil {
		t.Fatal(err)
	}
	waitFor("reverse pull on the replacement", func() bool {
		return received(b, a, "after-reconnect", valueA, "tcp-long-inbound")
	})
	if guardA.catalogAttempts.Load() != 0 || guardB.catalogAttempts.Load() != 0 {
		t.Fatalf("unexpected UDP catalog traffic on usable TCP: A=%d B=%d", guardA.catalogAttempts.Load(), guardB.catalogAttempts.Load())
	}
}

type catalogTestDatagram struct {
	gossip.DatagramIO
	blockCatalog    atomic.Bool
	catalogAttempts atomic.Int32
	pings           atomic.Int32
	pongs           atomic.Int32
}

func (d *catalogTestDatagram) WriteDatagram(data []byte, addr *net.UDPAddr) (int, error) {
	if d.blockCatalog.Load() {
		if message, err := gossip.UnmarshalMessage(data); err == nil {
			switch message.Type {
			case gossip.MessageFetchCatalogPage, gossip.MessageCatalogPage:
				d.catalogAttempts.Add(1)
				return len(data), nil
			case gossip.MessagePing:
				d.pings.Add(1)
			case gossip.MessagePong:
				d.pongs.Add(1)
			}
		}
	}
	return d.DatagramIO.WriteDatagram(data, addr)
}

type unavailableShortPull struct{ attempts atomic.Int32 }

func (client *unavailableShortPull) Exchange(context.Context, string, *gossip.ObjectPullRequest) (*gossip.ObjectPullResponse, error) {
	client.attempts.Add(1)
	return nil, errors.New("test disables short TCP")
}

func TestPersistentGossipPullAuthenticatesColdPeersUntilRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	owners, parentKey, _, keyB := buildPeerStateTestOwners(t)
	verifiedAValue, verifiedBValue := *owners.verified, *owners.verified
	verifiedBValue.ManagedZone, verifiedBValue.IdentityPrivateKey = "node-b.catofes.", keyB
	verifiedAValue.Network = zone.CloneNetworkState(owners.verified.Network)
	verifiedBValue.Network = zone.CloneNetworkState(owners.verified.Network)
	for _, pair := range []struct {
		local *corestate.VerifiedState
		peer  zone.ZonePath
	}{{&verifiedAValue, verifiedBValue.ManagedZone}, {&verifiedBValue, verifiedAValue.ManagedZone}} {
		delete(pair.local.Network.Zones, pair.peer)
		delete(pair.local.Network.Zones[pair.peer.Parent()].Delegations, pair.peer)
	}
	configA, configB := defaultAppConfig(), defaultAppConfig()
	configA.PeerID, configA.ListenAddr = verifiedAValue.ManagedZone.String(), "127.0.0.1:0"
	configB.PeerID, configB.ListenAddr = verifiedBValue.ManagedZone.String(), "127.0.0.1:0"
	transportA, err := listenTestGossipTransport(configA.ListenAddr, gossip.UDPConfig{PeerID: configA.PeerID})
	if err != nil {
		t.Fatal(err)
	}
	defer transportA.Close()
	transportB, err := listenTestGossipTransport(configB.ListenAddr, gossip.UDPConfig{PeerID: configB.PeerID})
	if err != nil {
		t.Fatal(err)
	}
	defer transportB.Close()
	transportA.SetPeers(map[string]*net.UDPAddr{configB.PeerID: transportB.LocalAddr()})
	transportB.SetPeers(map[string]*net.UDPAddr{configA.PeerID: transportA.LocalAddr()})
	configA.Bootstrap = []syncConfigPeer{{ID: configB.PeerID, Addr: transportB.LocalAddr().String()}}
	configB.Bootstrap = []syncConfigPeer{{ID: configA.PeerID, Addr: transportA.LocalAddr().String()}}

	a := newTestDaemonFromOwners(&testApp{Clock: time.Now}, &verifiedAValue, nil, &photonlinux.LinuxState{}, configA, time.Second)
	b := newTestDaemonFromOwners(&testApp{Clock: time.Now}, &verifiedBValue, nil, &photonlinux.LinuxState{}, configB, time.Second)
	defer a.Close()
	defer b.Close()
	setTestGossipTransport(t, a, transportA)
	setTestGossipTransport(t, b, transportB)
	for _, daemon := range []*Daemon{a, b} {
		if err := startGossipTCP(ctx, daemon); err != nil {
			t.Fatal(err)
		}
	}
	// The address book can start TCP before Gossip applies any snapshots.
	for {
		pathsA := a.gossipDriver.GossipTCPPeers()[configB.PeerID]
		pathsB := b.gossipDriver.GossipTCPPeers()[configA.PeerID]
		if pathsA.Outbound.State == "connected" && pathsA.Inbound.State == "connected" &&
			pathsB.Outbound.State == "connected" && pathsB.Inbound.State == "connected" {
			if pathsA.Outbound.Local != pathsB.Inbound.Remote || pathsB.Outbound.Local != pathsA.Inbound.Remote ||
				pathsA.Outbound.Local == pathsA.Inbound.Local {
				t.Fatalf("expected two independently initiated connections: A=%+v B=%+v", pathsA, pathsB)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("cold peer TLS connections: %v, A=%+v B=%+v", ctx.Err(), pathsA, pathsB)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if a.State.Common.ReadView().State.Network.Zones[verifiedBValue.ManagedZone] != nil ||
		b.State.Common.ReadView().State.Network.Zones[verifiedAValue.ManagedZone] != nil {
		t.Fatal("TLS handshake proof changed the committed Zone catalog")
	}
	// A must close both its outgoing and accepted connections when its
	// committed view revokes B.
	parentState := *owners.verified
	parentState.ManagedZone, parentState.IdentityPrivateKey = "catofes.", parentKey
	parentStore := corestate.NewStore(&parentState, nil, nil)
	defer parentStore.Close()
	now := time.Now()
	if _, err := parentStore.ApplyLocalIntent(ctx, corestate.RevokeDelegationIntent{
		Parent: parentState.ManagedZone, Child: verifiedBValue.ManagedZone, Reason: "test revocation",
	}, now); err != nil {
		t.Fatal(err)
	}
	parent, err := corestate.Snapshot(parentStore.ReadView().State.Network, parentState.ManagedZone)
	if err != nil {
		t.Fatal(err)
	}
	result, err := a.State.Common.ApplyRemoteBatch(ctx, "catofes.", []corestate.RemoteSnapshot{
		{Snapshot: parent, Limits: corestate.DefaultSyncLimits()},
	}, now)
	if err != nil || !a.State.Common.IsZoneRevoked(verifiedBValue.ManagedZone, now) {
		t.Fatalf("revocation was not committed: %+v, err=%v", result, err)
	}
	a.refreshGossipDiscovery()
	for {
		paths := a.gossipDriver.GossipTCPPeers()[configB.PeerID]
		if paths.Outbound.State != "connected" && paths.Inbound.State != "connected" {
			break
		}
		if err := pumpEventLoopSync(ctx, []*Daemon{a, b}, []*gossip.UDPTransport{transportA, transportB}); err != nil {
			t.Fatalf("revocation did not close both connections: %v, paths=%+v", err, paths)
		}
	}
}

func TestPersistentGossipPullDetectsLegacyPeerOverTCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	verifiedA, configA, verifiedB, configB := buildTestABVerifiedStates(t)
	listener, err := net.Listen("tcp", configB.ListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	configA.Bootstrap = []syncConfigPeer{{ID: configB.PeerID, Addr: listener.Addr().String()}}
	a := newTestDaemonFromOwners(&testApp{Clock: time.Now}, verifiedA, nil, &photonlinux.LinuxState{}, configA, time.Second)
	b := newTestDaemonFromOwners(&testApp{Clock: time.Now}, verifiedB, nil, &photonlinux.LinuxState{}, configB, time.Second)
	defer a.Close()
	defer b.Close()
	// Start B with only the original framed request/response server.
	if err := b.gossipDriver.StartTCP(ctx, corehost.TCPConfig{Listener: listener}); err != nil {
		t.Fatal(err)
	}
	dialed := make(chan struct{}, 2)
	if err := a.gossipDriver.StartTCP(ctx, corehost.TCPConfig{Short: corehost.TCPClientConfig{Client: corehost.ShortTCPClient{}}, Dial: func(ctx context.Context, addr string) (net.Conn, error) {
		select {
		case dialed <- struct{}{}:
		default:
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}}); err != nil {
		t.Fatal(err)
	}
	for {
		path := a.gossipDriver.GossipTCPPeers()[configB.PeerID].Outbound
		if path.State == "legacy" {
			if path.NextRetryUnix < time.Now().Add(4*time.Minute).Unix() {
				t.Fatalf("legacy result must be cached: %+v", path)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("legacy negotiation did not complete: %+v", path)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := a.handleSyncTimerEvent(ctx, true); err != nil {
		t.Fatal(err)
	}
	digests := corestate.ZoneDigests(verifiedB.Network)
	summary := corestate.CatalogSummaryForDigests(digests)
	for _, message := range []*gossip.Message{
		{Type: gossip.MessagePong, PeerID: configB.PeerID, Pong: &gossip.Pong{Summary: summary}},
		{Type: gossip.MessageCatalogPage, PeerID: configB.PeerID, CatalogPage: &corestate.CatalogPage{CatalogRoot: summary.CatalogRoot, Entries: digests}},
	} {
		event := corehost.GossipPacketReceived{Packet: &gossip.Packet{Message: message}}
		if _, err := a.handleGossipDriverEvent(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case event := <-a.gossipDriver.Completions():
		if _, err := a.handleGossipDriverEvent(ctx, event); err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("legacy object pull did not complete")
	}
	diagnostics, _ := a.gossipDriver.Observability.Snapshot(configB.PeerID, time.Now())
	if stats := diagnostics.ObjectPullStats; stats == nil || stats.LastTransport != "tcp-short" || stats.Successes != 1 {
		t.Fatalf("v1 pull after failed v2 negotiation: %+v", stats)
	}
	if a.State.Common.ReadView().State.Network.Zones[verifiedB.ManagedZone] == nil {
		t.Fatal("legacy object pull did not commit the remote zone")
	}
	if got := len(dialed); got != 1 {
		t.Fatalf("expected one capability probe, got %d", got)
	}
}
