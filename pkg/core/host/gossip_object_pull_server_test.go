package host

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
)

func TestGossipDriverGossipObjectPullServerServesAndOwnsListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("TCP sockets are unavailable: %v", err)
	}
	network := zone.NewNetworkState()
	network.Zones["node-a."] = zone.NewZoneState("node-a.", &zone.ZoneAuthority{Zone: "node-a.", Epoch: 1, Threshold: 1})
	driver := NewGossipDriver(NewClock(nil), DefaultEventBuffer, corestate.NewStore(&corestate.VerifiedState{Network: network}, nil, nil), GossipDriverConfig{})
	defer driver.Stop()
	if err := driver.StartTCP(t.Context(), TCPConfig{Listener: listener, MaxConnections: 1, ConnectionDeadline: time.Second}); err != nil {
		t.Fatalf("StartTCP: %v", err)
	}

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	response, err := gossip.ExchangeObjectPull(conn, &gossip.ObjectPullRequest{Type: gossip.ObjectPullZone, Zone: "node-a."})
	_ = conn.Close()
	if err != nil {
		t.Fatalf("ExchangeObjectPull: %v", err)
	}
	if !response.OK || response.Snapshot == nil || response.Snapshot.Zone != "node-a." {
		t.Fatalf("response = %#v, want OK", response)
	}

	driver.Stop()
	if conn, err := net.DialTimeout("tcp", listener.Addr().String(), 50*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("listener still accepts after GossipDriver.Stop")
	}
}

func TestGossipDriverGossipObjectPullServerValidatesSingleOwnership(t *testing.T) {
	driver := NewGossipDriver(NewClock(nil), DefaultEventBuffer, nil, GossipDriverConfig{})
	defer driver.Stop()
	if err := driver.StartTCP(t.Context(), TCPConfig{Listener: nil}); !errors.Is(err, ErrGossipObjectPullListenerRequired) {
		t.Fatalf("nil listener error = %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("TCP sockets are unavailable: %v", err)
	}
	if err := driver.StartTCP(t.Context(), TCPConfig{Listener: listener}); err != nil {
		_ = listener.Close()
		t.Fatalf("first start: %v", err)
	}
	second, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("second TCP listener is unavailable: %v", err)
	}
	defer second.Close()
	if err := driver.StartTCP(t.Context(), TCPConfig{Listener: second}); !errors.Is(err, ErrGossipTCPAlreadyStarted) {
		t.Fatalf("second start error = %v", err)
	}
}

func TestGossipDriverGossipObjectPullServerRejectsConnectionsAboveLimit(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("TCP sockets are unavailable: %v", err)
	}
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	store := &blockingObjectPullStore{memoryGossipStateStore: &memoryGossipStateStore{views: []corestate.View{loadedGossipState()}}, entered: entered, release: release}
	driver := NewGossipDriver(NewClock(nil), DefaultEventBuffer, store, GossipDriverConfig{})
	defer driver.Stop()
	defer close(release)
	if err := driver.StartTCP(t.Context(), TCPConfig{Listener: listener, MaxConnections: 1, ConnectionDeadline: time.Second}); err != nil {
		t.Fatal(err)
	}

	first, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("Dial(first): %v", err)
	}
	defer first.Close()
	firstDone := make(chan error, 1)
	go func() {
		_, err := gossip.ExchangeObjectPull(first, &gossip.ObjectPullRequest{Type: gossip.ObjectPullZone, Zone: "node-a."})
		firstDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first request did not enter lookup")
	}

	second, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("Dial(second): %v", err)
	}
	_ = second.SetDeadline(time.Now().Add(time.Second))
	if _, err := gossip.ExchangeObjectPull(second, &gossip.ObjectPullRequest{Type: gossip.ObjectPullZone, Zone: "node-b."}); err == nil {
		_ = second.Close()
		t.Fatal("second request succeeded above connection limit")
	}
	_ = second.Close()

	release <- struct{}{}
	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatalf("first request failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("first request did not complete")
	}
}

// Block the real store read so the first connection occupies the server slot.
type blockingObjectPullStore struct {
	*memoryGossipStateStore
	entered chan struct{}
	release chan struct{}
}

func (store *blockingObjectPullStore) ReadView() corestate.View {
	store.entered <- struct{}{}
	<-store.release
	return store.memoryGossipStateStore.ReadView()
}

func (store *blockingObjectPullStore) ReadZoneSnapshot(path zone.ZonePath, now time.Time) (*corestate.ZoneSnapshot, bool, error) {
	view := store.ReadView()
	return corestate.NewStore(view.State, nil, nil).ReadZoneSnapshot(path, now)
}

func (store *blockingObjectPullStore) PeerCheckpoints(ids []string) map[string]corestate.PeerCheckpoint {
	view := store.ReadView()
	out := make(map[string]corestate.PeerCheckpoint)
	if view.Gossip != nil {
		for _, id := range ids {
			if p, ok := view.Gossip.Peers[id]; ok {
				out[id] = p
			}
		}
	}
	return out
}

func (store *blockingObjectPullStore) ReadCatalog() *corestate.CatalogView {
	v := store.ReadView()
	if v.State == nil || v.State.Network == nil {
		return nil
	}
	return &corestate.CatalogView{ManagedZone: v.State.ManagedZone, Digests: corestate.ZoneDigests(v.State.Network)}
}
