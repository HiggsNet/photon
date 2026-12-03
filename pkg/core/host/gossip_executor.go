package host

import (
	"context"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

const (
	GossipPhaseApply       = "snapshot_apply"
	GossipPhaseSend        = "send"
	GossipPhaseObjectPull  = "object_pull"
	GossipPhaseTimer       = "timer"
	GossipPhasePersistence = "persistence"
)

// GossipSnapshotApplyResult returns committed changes and application results.
type GossipSnapshotApplyResult struct {
	NetworkChanged bool
	Events         []gossip.SyncEvent
}

// GossipExecutionIssue reports a failed effect without making platform
// logging part of protocol policy.
type GossipExecutionIssue struct {
	Phase  string
	PeerID string
	Err    error
}

// GossipSender is the narrow outbound datagram capability used by GossipDriver.
type GossipSender interface {
	SendGossip(context.Context, gossip.OutboundMessage) error
}

// GossipExecutionResult is the common executor outcome consumed by the host
// event loop.
type GossipExecutionResult struct {
	NetworkChanged bool
	// Events must advance on the consumer after the ordered effects finish.
	Events []gossip.SyncEvent
}

// ExecuteGossipActions applies snapshots, sends messages, submits pulls,
// updates timers and persists the checkpoint in that order.
func (driver *GossipDriver) ExecuteGossipActions(
	ctx context.Context,
	session *gossip.SyncSession,
	actions []gossip.SyncAction,
	controller GossipSender,
) GossipExecutionResult {
	var result GossipExecutionResult
	if driver == nil || controller == nil || driver.gossipState == nil {
		return result
	}
	if ctx == nil {
		ctx = context.Background()
	}
	plan := PlanGossipActions(actions)
	peerID := ""
	if session != nil {
		peerID = session.PeerID
	}
	if len(plan.Snapshots) > 0 {
		applyResult, err := driver.applyGossipSnapshots(ctx, peerID, plan.Snapshots)
		if err != nil {
			driver.reportGossipIssue(GossipExecutionIssue{Phase: GossipPhaseApply, PeerID: peerID, Err: err})
			for _, snapshot := range plan.Snapshots {
				if snapshot.Snapshot != nil {
					result.Events = append(result.Events, &gossip.SnapshotAppliedEvent{PeerID: peerID, Zone: snapshot.Snapshot.Zone, Err: err})
				}
			}
			return result
		}
		result.NetworkChanged = applyResult.NetworkChanged
		result.Events = applyResult.Events
	}

	var tcpCatalogBudget time.Duration
	for _, outbound := range plan.Outbound {
		if outbound.Message.Type == gossip.MessageFetchCatalogPage {
			if driver.pulls().bootstrapOnly(outbound.PeerID) || driver.transport.tcpForRead().bootstrapPending() {
				if err := driver.submitTCPCatalog(session, outbound, true); err != nil {
					result.Events = append(result.Events, &gossip.CatalogPageTimeoutEvent{PeerID: outbound.PeerID, Err: err})
				} else {
					tcpCatalogBudget = gossip.LongObjectPullBudget + tcpConnectBudget
				}
				continue
			}
			if driver.transport.tcpForRead().canPullCatalog(outbound.PeerID) && driver.submitTCPCatalog(session, outbound, false) == nil {
				tcpCatalogBudget = gossip.LongObjectPullBudget
				continue
			}
		}
		var err error
		if outbound.Message.Type == gossip.MessageFetchZone {
			err = driver.chunks.requestZone(ctx, outbound, controller)
		} else {
			err = controller.SendGossip(ctx, outbound)
		}
		if err != nil {
			driver.reportGossipIssue(GossipExecutionIssue{Phase: GossipPhaseSend, PeerID: outbound.PeerID, Err: err})
		}
	}
	for _, pull := range plan.ObjectPulls {
		if err := driver.submitGossipPullJob(session, objectPullJob{action: pull}); err != nil {
			driver.reportGossipIssue(GossipExecutionIssue{Phase: GossipPhaseObjectPull, PeerID: pull.PeerID, Err: err})
			result.Events = append(result.Events, &gossip.ObjectPullResultEvent{PeerID: pull.PeerID, Zone: pull.Zone, Err: err})
		}
	}
	for _, timer := range plan.Timers {
		if start, ok := timer.(gossip.StartTimerAction); tcpCatalogBudget > 0 && ok &&
			(start.Kind == gossip.TimerKindCatalogPage || start.Kind == gossip.TimerKindRound) {
			continue
		}
		if _, err := driver.ApplyGossipTimerAction(timer); err != nil {
			driver.reportGossipIssue(GossipExecutionIssue{Phase: GossipPhaseTimer, PeerID: syncActionPeerID(timer), Err: err})
		}
	}
	if tcpCatalogBudget > 0 {
		// The transfer worker owns the TCP deadline. Keep the round alive
		// while its completion (or UDP retry) is waiting to be consumed.
		_, _ = driver.ApplyGossipTimerAction(gossip.CancelTimerAction{PeerID: peerID, Kind: gossip.TimerKindCatalogPage})
		_, err := driver.ApplyGossipTimerAction(gossip.StartTimerAction{
			PeerID: peerID, Kind: gossip.TimerKindRound,
			Deadline: driver.schedulerForRead().clock.Now().Add(tcpCatalogBudget + session.CatalogPageTimeout()),
		})
		if err != nil {
			driver.reportGossipIssue(GossipExecutionIssue{Phase: GossipPhaseTimer, PeerID: peerID, Err: err})
		}
	}
	if err := driver.commitGossipEventCheckpoint(ctx, session, driver.schedulerForRead().clock.Now()); err != nil {
		driver.reportGossipIssue(GossipExecutionIssue{Phase: GossipPhasePersistence, PeerID: peerID, Err: err})
	}
	return result
}

func syncActionPeerID(action gossip.SyncAction) string {
	switch typed := action.(type) {
	case gossip.StartTimerAction:
		return typed.PeerID
	case gossip.CancelTimerAction:
		return typed.PeerID
	default:
		return ""
	}
}
