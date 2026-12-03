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
	peerID    string
	cursor    string
	deadline  time.Time
	bootstrap bool
}

type catalogPullResult struct {
	request  *catalogPullRequest
	response *gossip.ObjectPullResponse
	path     string
	err      error
}

func (driver *GossipDriver) submitBootstrapCatalog(session *gossip.SyncSession, outbound gossip.OutboundMessage) error {
	if !driver.isGossipBootstrapPeer(outbound.PeerID) {
		return fmt.Errorf("auto-join peer %s is not a configured bootstrap", outbound.PeerID)
	}
	request := &catalogPullRequest{peerID: outbound.PeerID, cursor: outbound.Message.FetchCatalogPage.Cursor, bootstrap: true}
	return driver.submitGossipPullJob(session, objectPullJob{catalog: request})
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
		request := &catalogPullRequest{
			peerID: outbound.PeerID, cursor: outbound.Message.FetchCatalogPage.Cursor,
			deadline: time.Now().Add(remaining / 2),
		}
		return driver.submitGossipPullJob(session, objectPullJob{catalog: request}) == nil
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

func (pulls *objectPullDriver) pullCatalog(round *objectPullRound, job *catalogPullRequest) *catalogPullResult {
	result := &catalogPullResult{request: job}
	var session *tcpSession
	deadline := job.deadline
	if job.bootstrap {
		session = round.bootstrapConnection()
		if session == nil {
			var err error
			session, err = pulls.tcp.dialBootstrap(round, job.peerID)
			if err != nil {
				result.err = fmt.Errorf("auto-join TLS: %w", err)
				return result
			}
			round.mu.Lock()
			round.bootstrap = session
			round.mu.Unlock()
		}
		deadline = time.Now().Add(gossip.ObjectPullBudget)
	}
	ctx, cancel := context.WithDeadline(round.ctx, deadline)
	defer cancel()
	request := &gossip.ObjectPullRequest{Type: gossip.ObjectPullCatalogPage, Cursor: job.cursor}
	response, exchange, err := pulls.tcp.exchangeTCP(ctx, job.peerID, request, session)
	if err != nil && job.bootstrap {
		err = fmt.Errorf("auto-join catalog: %w", err)
	}
	result.response, result.path, result.err = response, exchange.path, err
	return result
}

// finishTCPCatalog runs after the host has matched the result to its current
// request. The host chooses whether to deliver a page, retry over UDP, or fail.
func (driver *GossipDriver) finishTCPCatalog(ctx context.Context, result *catalogPullResult, sender GossipSender) gossip.SyncEvent {
	request, reply, err := result.request, result.response, result.err
	peerID, cursor := request.peerID, request.cursor
	if err == nil && reply != nil && reply.OK && reply.CatalogPage != nil && reply.Snapshot == nil {
		driver.logGossip(slog.LevelDebug, "tcp_catalog_page", peerID, "catalog_page", nil, map[string]any{"cursor": cursor, "transport": result.path})
		return &gossip.CatalogPageReceivedEvent{PeerID: peerID, Page: reply.CatalogPage}
	}
	unavailable := err == nil && reply == nil && result.path == ""
	if !request.bootstrap && (unavailable || errors.Is(err, errTCPObjectPullDisconnected) || errors.Is(err, context.DeadlineExceeded)) {
		outbound := gossip.OutboundMessage{PeerID: peerID, Message: &gossip.Message{
			Type: gossip.MessageFetchCatalogPage, FetchCatalogPage: &gossip.FetchCatalogPage{Cursor: cursor},
		}}
		if err := sender.SendGossip(ctx, outbound); err != nil {
			driver.reportGossipIssue(GossipExecutionIssue{Phase: GossipPhaseSend, PeerID: peerID, Err: err})
		}
		return nil
	}
	if err == nil {
		if reply != nil && !reply.OK && reply.Error != "" {
			err = fmt.Errorf("catalog request rejected: %.512s", reply.Error)
		} else {
			err = errors.New("invalid catalog page response")
		}
		if request.bootstrap {
			err = fmt.Errorf("auto-join catalog: %w", err)
		}
	}
	driver.logGossip(slog.LevelDebug, "tcp_catalog_page_failed", peerID, "catalog_page", err, map[string]any{"cursor": cursor, "transport": result.path})
	return &gossip.CatalogPageTimeoutEvent{PeerID: peerID, Err: err}
}
