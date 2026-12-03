package host

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
)

const GossipChunkRepairNamespace = "gossip_chunk_repair"

var ErrGossipChunkStoreUnavailable = errors.New("gossip chunk store is unavailable")

// ChunkTransferDriver runs UDP snapshot transfers on the host event loop.
type ChunkTransferDriver struct {
	transport  *Transport
	scheduler  func() *Scheduler
	source     gossip.ObjectPullSource
	localPeer  string
	revoked    func(string, time.Time) bool
	log        func(slog.Level, string, string, string, error, map[string]any)
	assemblies *gossip.ChunkAssemblyStore
	sent       *gossip.SentChunkCache

	mu      sync.RWMutex
	sends   map[TimerID]*gossipChunkSend
	stopped bool
}

func newChunkTransferDriver(transport *Transport, scheduler func() *Scheduler, source gossip.ObjectPullSource, localPeer string, revoked func(string, time.Time) bool, log func(slog.Level, string, string, string, error, map[string]any)) *ChunkTransferDriver {
	return &ChunkTransferDriver{
		transport: transport, scheduler: scheduler, source: source, localPeer: localPeer, revoked: revoked, log: log,
		assemblies: gossip.NewChunkAssemblyStore(), sent: gossip.NewSentChunkCache(), sends: make(map[TimerID]*gossipChunkSend),
	}
}

func (chunks *ChunkTransferDriver) stop() {
	chunks.mu.Lock()
	defer chunks.mu.Unlock()
	chunks.stopped = true
	chunks.sends = nil
	chunks.assemblies.Close()
	chunks.sent.Close()
}

func (chunks *ChunkTransferDriver) repair(ctx context.Context, peer string, transferID []byte, now time.Time, sender GossipSender) (sendErr, timerErr error) {
	nack := chunks.assemblies.BuildRepairNACK(peer, transferID, now)
	if nack == nil {
		return nil, nil
	}
	sendErr = sender.SendGossip(ctx, gossip.OutboundMessage{PeerID: peer, Message: &gossip.Message{Type: gossip.MessageObjectChunkNACK, ObjectChunkNACK: nack}})
	return sendErr, chunks.scheduleRepair(peer, transferID)
}

// handleChunk owns bounded assembly, repair scheduling, snapshot
// decoding/root verification and completion delivery.
func (chunks *ChunkTransferDriver) handleChunk(message *gossip.Message, now time.Time) (*gossip.ObjectChunkEvent, error) {
	if chunks == nil {
		return nil, ErrGossipDriverStopped
	}
	if message == nil || message.ObjectChunk == nil {
		return nil, nil
	}
	chunk := message.ObjectChunk
	data, complete, err := chunks.addChunk(message.PeerID, chunk, now)
	if err != nil {
		return &gossip.ObjectChunkEvent{PeerID: message.PeerID, Zone: chunk.Zone, Err: err}, err
	}
	if !complete {
		return nil, chunks.scheduleRepair(message.PeerID, chunk.TransferID)
	}
	if chunk.Object != gossip.ObjectPullZone {
		return nil, nil
	}
	snapshot, err := gossip.DecodeZoneSnapshotObject(data)
	if err == nil && len(chunk.RootHash) > 0 {
		actualRoot := corestate.ZoneRoot(corestate.ZoneStateFromSnapshot(snapshot))
		if !bytes.Equal(chunk.RootHash, actualRoot) {
			err = fmt.Errorf("chunk snapshot root mismatch for %s: advertised %x, decoded %x", snapshot.Zone, chunk.RootHash, actualRoot)
		}
	}
	if err != nil {
		return &gossip.ObjectChunkEvent{PeerID: message.PeerID, Zone: chunk.Zone, Err: err}, err
	}
	return &gossip.ObjectChunkEvent{PeerID: message.PeerID, Zone: chunk.Zone, Snapshot: snapshot}, nil
}

// addChunk adds one UDP chunk to this host's bounded in-memory
// assembly store. Chunk state is scoped to one GossipDriver and never persisted.
func (chunks *ChunkTransferDriver) addChunk(peerID string, chunk *gossip.ObjectChunk, now time.Time) ([]byte, bool, error) {
	if chunks == nil || chunks.assemblies == nil {
		return nil, false, ErrGossipChunkStoreUnavailable
	}
	chunks.mu.RLock()
	defer chunks.mu.RUnlock()
	if chunks.stopped {
		return nil, false, ErrGossipDriverStopped
	}
	scheduler := chunks.scheduler()
	data, complete, err := chunks.assemblies.Add(peerID, chunk, now)
	if complete && chunk != nil {
		scheduler.Cancel(gossipChunkRepairTimerID(peerID, chunk.TransferID))
	}
	return data, complete, err
}

// scheduleRepair puts the gossip-selected quiet deadline onto the
// one GossipDriver scheduler. No protocol package creates a timer or goroutine.
func (chunks *ChunkTransferDriver) scheduleRepair(peerID string, transferID []byte) error {
	if chunks == nil || chunks.assemblies == nil {
		return ErrGossipChunkStoreUnavailable
	}
	chunks.mu.RLock()
	defer chunks.mu.RUnlock()
	if chunks.stopped {
		return ErrGossipDriverStopped
	}
	scheduler := chunks.scheduler()
	deadline, ok := chunks.assemblies.RepairDeadline(peerID, transferID)
	if !ok {
		return nil
	}
	_, err := scheduler.Schedule(gossipChunkRepairTimerID(peerID, transferID), deadline)
	return err
}

func (chunks *ChunkTransferDriver) cancelReceive(peerID string) {
	if chunks != nil && chunks.assemblies != nil {
		chunks.assemblies.DropPeer(peerID)
		chunks.scheduler().CancelOwner(GossipChunkRepairNamespace, peerID)
	}
}

func (chunks *ChunkTransferDriver) cancelPeer(peerID string) {
	chunks.cancelReceive(peerID)
	chunks.scheduler().CancelOwner(GossipChunkSendNamespace, peerID)
	chunks.mu.Lock()
	defer chunks.mu.Unlock()
	for id := range chunks.sends {
		if id.Owner == peerID {
			delete(chunks.sends, id)
		}
	}
	chunks.sent.DropPeer(peerID)
}

func (chunks *ChunkTransferDriver) requestZone(ctx context.Context, outbound gossip.OutboundMessage, sender GossipSender) error {
	chunks.mu.RLock()
	stopped := chunks.stopped
	chunks.mu.RUnlock()
	if stopped {
		return ErrGossipDriverStopped
	}
	return sender.SendGossip(ctx, outbound)
}

func gossipChunkRepairTimerID(peerID string, transferID []byte) TimerID {
	return TimerID{Namespace: GossipChunkRepairNamespace, Owner: peerID, Key: hex.EncodeToString(transferID)}
}
