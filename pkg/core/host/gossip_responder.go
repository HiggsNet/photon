package host

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
)

func (transfer *ChunkTransferDriver) serveZone(ctx context.Context, peerID string, request *gossip.FetchZone, sender GossipSender, budget int) (int, error) {
	if request == nil || transfer.source == nil {
		return 0, nil
	}
	now := transfer.scheduler().clock.Now()
	snapshot, revoked, err := transfer.source.ReadZoneSnapshot(request.Zone, now)
	if err != nil {
		transfer.log(slog.LevelDebug, "fetch_zone_snapshot_missing", peerID, "responder", err, map[string]any{"zone": request.Zone})
		return 0, nil
	}
	if revoked || snapshot == nil {
		return 0, nil
	}
	chunks, err := transfer.buildSnapshotChunks(peerID, snapshot, budget, now)
	if err != nil {
		return 0, err
	}
	transfer.mu.RLock()
	active := transfer.sends[gossipChunkSendTimerID(peerID, chunks[0].TransferID)] != nil
	transfer.mu.RUnlock()
	if active {
		return 0, nil
	}
	return len(chunks), transfer.queueSend(ctx, peerID, chunks, sender)
}

func (transfer *ChunkTransferDriver) buildSnapshotChunks(peerID string, snapshot *corestate.ZoneSnapshot, budget int, now time.Time) ([]*gossip.ObjectChunk, error) {
	transferID := make([]byte, 16)
	if _, err := rand.Read(transferID); err != nil {
		return nil, fmt.Errorf("create gossip chunk transfer id: %w", err)
	}
	chunks, err := gossip.BuildZoneSnapshotChunks(snapshot, budget, transfer.localPeer, transferID)
	if err != nil {
		return nil, err
	}
	return transfer.sent.Put(peerID, transferID, chunks, now)
}

func (transfer *ChunkTransferDriver) handleNACK(ctx context.Context, message *gossip.Message, sender GossipSender) (int, error) {
	if message == nil || message.ObjectChunkNACK == nil {
		return 0, nil
	}
	now := transfer.scheduler().clock.Now()
	chunks := transfer.sent.Repair(message.PeerID, message.ObjectChunkNACK, now)
	return len(chunks), transfer.queueSend(ctx, message.PeerID, chunks, sender)
}

func (driver *GossipDriver) configureObjectPull(pulls *ObjectPullDriver) {
	pulls.source = driver.gossipState
	pulls.catalog = driver.buildGossipCatalogPage
	pulls.datagramBudget = func() int {
		if udp := driver.Transport().UDP(); udp != nil {
			return udp.MaxMessageBytes()
		}
		return driver.GossipConfig().MaxDatagramBytes
	}
	pulls.now = func() time.Time { return driver.schedulerForRead().clock.Now() }
	pulls.log = driver.logGossip
	pulls.observeAttempt = driver.observeObjectPullAttempt
	pulls.observeResult = driver.observeObjectPullResult
}

// serveRequest reads verified snapshots or catalog pages for a remote peer.
func (pulls *ObjectPullDriver) serveRequest(request *gossip.ObjectPullRequest, allowCatalog bool, now time.Time) *gossip.ObjectPullResponse {
	if allowCatalog && request != nil && request.Type == gossip.ObjectPullCatalogPage {
		page, err := pulls.catalog(request.Cursor, pulls.datagramBudget())
		if err != nil {
			return &gossip.ObjectPullResponse{Error: err.Error()}
		}
		if page == nil {
			return &gossip.ObjectPullResponse{Error: "catalog unavailable"}
		}
		return &gossip.ObjectPullResponse{OK: true, CatalogPage: page}
	}
	response := gossip.BuildObjectPullResponse(pulls.source, request, now)
	if response.OK && response.Snapshot != nil {
		pulls.log(slog.LevelDebug, "lookup_snapshot", "", "object_pull", nil, map[string]any{"zone": request.Zone.String(), "records": len(response.Snapshot.Records)})
	}
	return response
}
