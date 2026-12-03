package host

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

type catalogPullRequest struct {
	outbound  gossip.OutboundMessage
	deadline  time.Time
	bootstrap bool
}

func (driver *GossipDriver) bootstrapCatalogRound(peerID string) bool {
	if round := driver.pulls().round(peerID); round != nil && round.bootstrapOnly {
		return true
	}
	return driver.transport.tcpForRead().bootstrapPending()
}

func (driver *GossipDriver) submitBootstrapCatalog(session *gossip.SyncSession, outbound gossip.OutboundMessage) error {
	if !driver.isGossipBootstrapPeer(outbound.PeerID) {
		return fmt.Errorf("auto-join peer %s is not a configured bootstrap", outbound.PeerID)
	}
	request := &catalogPullRequest{outbound: outbound, bootstrap: true}
	return driver.submitGossipPullJob(session, outbound.PeerID, objectPullJob{catalog: request})
}

// Queue catalog I/O on the same bounded workers as Zone pulls. Reserve part
// of the existing page deadline for the UDP fallback.
func (driver *GossipDriver) submitGossipTCPCatalog(session *gossip.SyncSession, outbound gossip.OutboundMessage, timers []gossip.SyncAction) bool {
	if outbound.Message.Type != gossip.MessageFetchCatalogPage || !driver.transport.tcpForRead().canPullCatalog(outbound.PeerID) {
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
		request := &catalogPullRequest{outbound: outbound, deadline: time.Now().Add(remaining / 2)}
		return driver.submitGossipPullJob(session, outbound.PeerID, objectPullJob{catalog: request}) == nil
	}
	return false
}

func (p *tcpTransport) canPullCatalog(peerID string) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	peer := p.peers.tcpPeer(peerID)
	if peer == nil {
		return false
	}
	for _, session := range [2]*tcpSession{peer.outbound, peer.inbound} {
		if session != nil && session.protocol == gossip.ObjectPullCatalogALPN && session.failure() == nil {
			return true
		}
	}
	return false
}

// A nil event requests a UDP retry on the driver loop, where the request and
// round can still be checked. Protocol or authentication failures fail the round.
func (pulls *ObjectPullDriver) pullCatalog(round *objectPullRound, job *catalogPullRequest) gossip.SyncEvent {
	peerID := job.outbound.PeerID
	cursor := job.outbound.Message.FetchCatalogPage.Cursor
	var session *tcpSession
	deadline := job.deadline
	if job.bootstrap {
		session = round.bootstrapConnection()
		if session == nil {
			var err error
			session, err = pulls.transport.tcpForRead().dialBootstrap(round, peerID)
			if err != nil {
				return pulls.catalogError(peerID, cursor, "", fmt.Errorf("auto-join TLS: %w", err))
			}
			round.mu.Lock()
			round.bootstrap = session
			round.mu.Unlock()
		}
		deadline = time.Now().Add(gossip.ObjectPullBudget)
	}
	ctx, cancel := context.WithDeadline(round.ctx, deadline)
	defer cancel()
	request := &gossip.ObjectPullRequest{Type: gossip.ObjectPullCatalogPage, Cursor: cursor}
	reply, result, err := pulls.transport.exchangeTCP(ctx, peerID, request, session)
	if err == nil && reply != nil && reply.OK && reply.CatalogPage != nil && reply.Snapshot == nil {
		pulls.log(slog.LevelDebug, "tcp_catalog_page", peerID, "catalog_page", nil, map[string]any{"cursor": cursor, "transport": result.path})
		return &gossip.CatalogPageReceivedEvent{PeerID: peerID, Page: reply.CatalogPage}
	}
	if !job.bootstrap && (result.path == "" || errors.Is(err, context.DeadlineExceeded)) {
		return nil
	}
	if err == nil {
		err = errors.New("invalid catalog page response")
	}
	if job.bootstrap {
		err = fmt.Errorf("auto-join catalog: %w", err)
	}
	return pulls.catalogError(peerID, cursor, result.path, err)
}

func (pulls *ObjectPullDriver) catalogError(peerID, cursor, transport string, err error) gossip.SyncEvent {
	pulls.log(slog.LevelDebug, "tcp_catalog_page_failed", peerID, "catalog_page", err, map[string]any{"cursor": cursor, "transport": transport})
	return &gossip.CatalogPageTimeoutEvent{PeerID: peerID, Err: err}
}
