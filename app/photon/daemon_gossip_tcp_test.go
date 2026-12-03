package main

import (
	"bytes"
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HiggsNet/photon/internal/photonlinux"
	"github.com/HiggsNet/photon/pkg/core/gossip"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
)

func TestPersistentGossipPullBootstrapAndOneWayDial(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	verifiedA, configA, verifiedB, configB := buildTestABVerifiedStates(t)
	const catalogBudget = 180
	// A has an identity key but has not committed its delegation.
	delete(verifiedA.Network.Zones, verifiedA.ManagedZone)

	listen := func(cfg *appConfig) (*gossip.Transport, *catalogTestDatagram) {
		t.Helper()
		datagram, err := photonlinux.ListenGossipDatagram(cfg.ListenAddr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = datagram.Close() })
		guard := &catalogTestDatagram{DatagramIO: datagram}
		transport, err := gossip.NewTransport(gossip.Config{PeerID: cfg.PeerID, MaxMessageBytes: catalogBudget}, guard)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ListenAddr = transport.LocalAddr().String()
		return transport, guard
	}
	transportA, guardA := listen(configA)
	transportB, guardB := listen(configB)
	configA.Bootstrap = []syncConfigPeer{{ID: configB.PeerID, Addr: configB.ListenAddr}}
	transportA.AddPeer(configB.PeerID, transportB.LocalAddr())
	transportB.AddPeer(configA.PeerID, transportA.LocalAddr())

	a := newTestDaemonFromOwners(&testApp{Clock: time.Now}, verifiedA, nil, &photonlinux.LinuxState{}, configA, time.Second)
	b := newTestDaemonFromOwners(&testApp{Clock: time.Now}, verifiedB, nil, &photonlinux.LinuxState{}, configB, time.Second)
	defer a.Close()
	defer b.Close()
	setTestGossipTransport(t, a, transportA)
	setTestGossipTransport(t, b, transportB)

	if err := startObjectPullServer(ctx, b); err != nil {
		t.Fatal(err)
	}
	// Deliberately omit A's TCP listener. This models an outbound-only NAT host.
	dials := make(chan net.Conn, 4)
	if err := a.gossipDriver.StartPersistentObjectPull(ctx, func(ctx context.Context, addr string) (net.Conn, error) {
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
	}, a.objectPullExecutor); err != nil {
		t.Fatal(err)
	}
	drivers := []*Daemon{a, b}
	transports := []*gossip.Transport{transportA, transportB}
	waitFor := func(label string, ready func() bool) {
		t.Helper()
		for !ready() {
			if err := pumpEventLoopSync(ctx, drivers, transports); err != nil {
				t.Fatalf("%s: %v, A=%+v, B=%+v", label, err, a.gossipDriver.GossipTCPPeers(), b.gossipDriver.GossipTCPPeers())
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
	for _, service := range drivers {
		if err := service.gossipDriver.StartGossipObjectPullWorkers(ctx, service.objectPullExecutor, 0, 0); err != nil {
			t.Fatal(err)
		}
	}

	// An unmodified short-TCP client can still use the shared listener during auto-join.
	shortPull := func() {
		t.Helper()
		reply, err := (photonlinux.GossipObjectPullClient{}).Exchange(ctx, configB.ListenAddr,
			&gossip.ObjectPullRequest{Type: gossip.ObjectPullZone, Zone: "catofes."})
		if err != nil || !reply.OK || reply.Snapshot == nil {
			t.Fatalf("legacy pull: reply=%+v err=%v", reply, err)
		}
	}
	shortPull()
	if err := a.handleSyncTimerEvent(ctx, true); err != nil {
		t.Fatal(err)
	}
	waitFor("bootstrap via existing protocol", func() bool {
		return !gossip.AutoJoinPending(a.State.Common.ReadView().State)
	})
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
	initialConn := nextDial()
	waitFor("single authenticated connection", connected)
	shortPull()

	// After bootstrap, drop any UDP catalog traffic while leaving PING/PONG
	// available. Convergence must use TCP for both directory pages and objects.
	page, err := gossip.CatalogPageForDigests(b.State.Common.ReadCatalog().Digests, "", catalogBudget, configB.PeerID)
	if err != nil || page.NextCursor == "" {
		t.Fatalf("expected the test catalog to need several pages: page=%+v err=%v", page, err)
	}
	guardA.blockCatalog.Store(true)
	guardB.blockCatalog.Store(true)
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
}

func (d *catalogTestDatagram) WriteDatagram(data []byte, addr *net.UDPAddr) (int, error) {
	if d.blockCatalog.Load() {
		if message, err := gossip.UnmarshalMessage(data); err == nil &&
			(message.Type == gossip.MessageFetchCatalogPage || message.Type == gossip.MessageCatalogPage) {
			d.catalogAttempts.Add(1)
			return len(data), nil
		}
	}
	return d.DatagramIO.WriteDatagram(data, addr)
}

func TestPersistentGossipPullKeepsBothDirectionsUntilRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	owners, parentKey, _, keyB := buildPeerStateTestOwners(t)
	verifiedA := owners.verified
	verifiedBValue := *verifiedA
	verifiedBValue.ManagedZone, verifiedBValue.IdentityPrivateKey = "node-b.catofes.", keyB
	configA, configB := defaultAppConfig(), defaultAppConfig()
	configA.PeerID, configA.ListenAddr = verifiedA.ManagedZone.String(), "127.0.0.1:0"
	configB.PeerID, configB.ListenAddr = verifiedBValue.ManagedZone.String(), "127.0.0.1:0"
	transportA, err := listenTestGossipTransport(configA.ListenAddr, gossip.Config{PeerID: configA.PeerID})
	if err != nil {
		t.Fatal(err)
	}
	defer transportA.Close()
	transportB, err := listenTestGossipTransport(configB.ListenAddr, gossip.Config{PeerID: configB.PeerID})
	if err != nil {
		t.Fatal(err)
	}
	defer transportB.Close()
	transportA.AddPeer(configB.PeerID, transportB.LocalAddr())
	transportB.AddPeer(configA.PeerID, transportA.LocalAddr())
	configA.Bootstrap = []syncConfigPeer{{ID: configB.PeerID, Addr: transportB.LocalAddr().String()}}
	configB.Bootstrap = []syncConfigPeer{{ID: configA.PeerID, Addr: transportA.LocalAddr().String()}}

	a := newTestDaemonFromOwners(&testApp{Clock: time.Now}, verifiedA, nil, &photonlinux.LinuxState{}, configA, time.Second)
	b := newTestDaemonFromOwners(&testApp{Clock: time.Now}, &verifiedBValue, nil, &photonlinux.LinuxState{}, configB, time.Second)
	defer a.Close()
	defer b.Close()
	setTestGossipTransport(t, a, transportA)
	setTestGossipTransport(t, b, transportB)
	for _, daemon := range []*Daemon{a, b} {
		if err := startObjectPullServer(ctx, daemon); err != nil {
			t.Fatal(err)
		}
		if err := daemon.gossipDriver.StartGossipObjectPullWorkers(ctx, daemon.objectPullExecutor, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	// Discover both peers from the existing bootstrap address book.
	if err := a.handleSyncTimerEvent(ctx, true); err != nil {
		t.Fatal(err)
	}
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
		if err := pumpEventLoopSync(ctx, []*Daemon{a, b}, []*gossip.Transport{transportA, transportB}); err != nil {
			t.Fatalf("automatic TCP discovery: %v, A=%+v B=%+v", err, pathsA, pathsB)
		}
	}
	// A must close both its outgoing and accepted connections when its
	// committed view revokes B.
	parentState := a.State.Common.ReadView().State
	parentState.ManagedZone, parentState.IdentityPrivateKey = "catofes.", parentKey
	parentStore := corestate.NewStore(parentState, nil, nil)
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
		if err := pumpEventLoopSync(ctx, []*Daemon{a, b}, []*gossip.Transport{transportA, transportB}); err != nil {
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
	if err := b.gossipDriver.StartGossipObjectPullServer(ctx, listener, 0, 0); err != nil {
		t.Fatal(err)
	}
	dialed := make(chan struct{}, 2)
	if err := a.gossipDriver.StartPersistentObjectPull(ctx, func(ctx context.Context, addr string) (net.Conn, error) {
		select {
		case dialed <- struct{}{}:
		default:
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}, a.objectPullExecutor); err != nil {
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
	for range 2 {
		result := a.objectPullExecutor.PullGossipObject(ctx, gossip.StartObjectPullAction{
			PeerID: configB.PeerID, Zone: verifiedB.ManagedZone,
		})
		if result.Err != nil || result.Transport != "tcp-short" || result.Snapshot == nil {
			t.Fatalf("v1 pull after failed v2 negotiation: %+v", result)
		}
	}
	if got := len(dialed); got != 1 {
		t.Fatalf("expected one capability probe, got %d", got)
	}
}
