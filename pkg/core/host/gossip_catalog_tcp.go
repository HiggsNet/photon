package host

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

type gossipTCPCatalogRequest struct {
	outbound gossip.OutboundMessage
	deadline time.Time
}

// Queue catalog I/O on the same bounded workers as Zone pulls. Reserve part
// of the existing page deadline for the UDP fallback.
func (driver *GossipDriver) submitGossipTCPCatalog(session *gossip.SyncSession, outbound gossip.OutboundMessage, timers []gossip.SyncAction) bool {
	if outbound.Message.Type != gossip.MessageFetchCatalogPage || !driver.persistentObjectPull().canPullCatalog(outbound.PeerID) {
		return false
	}
	for _, action := range timers {
		timer, ok := action.(gossip.StartTimerAction)
		if !ok || timer.Kind != gossip.TimerKindCatalogPage || timer.PeerID != outbound.PeerID {
			continue
		}
		remaining := timer.Deadline.Sub(driver.schedulerForRead().clock.Now())
		if remaining <= 0 {
			return false
		}
		request := &gossipTCPCatalogRequest{outbound: outbound, deadline: time.Now().Add(remaining / 2)}
		return driver.submitGossipPullJob(session, outbound.PeerID, gossipObjectPullJob{catalog: request}) == nil
	}
	return false
}

func (p *tcpObjectPullPool) canPullCatalog(peerID string) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	peer := p.peers[peerID]
	if peer == nil {
		return false
	}
	for _, session := range [2]*tcpObjectPullSession{peer.outbound, peer.inbound} {
		if session != nil && session.protocol == gossip.ObjectPullCatalogALPN && session.failure() == nil {
			return true
		}
	}
	return false
}

// A nil event requests a UDP retry on the driver loop, where the request and
// round can still be checked. Protocol or authentication failures fail the round.
func (driver *GossipDriver) pullGossipTCPCatalog(ctx context.Context, job *gossipTCPCatalogRequest) gossip.SyncEvent {
	peerID := job.outbound.PeerID
	cursor := job.outbound.Message.FetchCatalogPage.Cursor
	ctx, cancel := context.WithDeadline(ctx, job.deadline)
	defer cancel()
	request := &gossip.ObjectPullRequest{Type: gossip.ObjectPullCatalogPage, Cursor: cursor}
	reply, _, transport, err := driver.persistentObjectPull().exchange(ctx, peerID, request, len(cursor)+32)
	if err == nil && reply != nil && reply.OK && reply.CatalogPage != nil && reply.Snapshot == nil {
		driver.logGossip(slog.LevelDebug, "tcp_catalog_page", peerID, "catalog_page", nil, map[string]any{"cursor": cursor, "transport": transport})
		return &gossip.CatalogPageReceivedEvent{PeerID: peerID, Page: reply.CatalogPage}
	}
	if transport == "" || errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	if err == nil {
		err = errors.New("invalid catalog page response")
	}
	driver.logGossip(slog.LevelDebug, "tcp_catalog_page_failed", peerID, "catalog_page", err, map[string]any{"cursor": cursor})
	return &gossip.CatalogPageTimeoutEvent{PeerID: peerID}
}
