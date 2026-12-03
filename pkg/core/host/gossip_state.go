package host

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
)

// GossipStateStore is the common committed-state dependency owned by one
// GossipDriver. Platform composition may serialize this store with its own
// driver bucket, but it must not reinterpret the returned verified state or
// maintain a second gossip projection.
type GossipStateStore interface {
	gossip.ObjectPullSource
	ReadView() corestate.View
	// ReadDiscoveryRecords returns a detached network and its verified Revision.
	ReadDiscoveryRecords(peerID, prefix string) *corestate.DiscoveryView
	ReadPeerAuthorization(string) *corestate.DiscoveryView
	IsZoneRevoked(zone.ZonePath, time.Time) bool
	ReadManagedZone() (zone.ZonePath, bool)
	ReadCatalog() *corestate.CatalogView
	PeerCheckpoints([]string) map[string]corestate.PeerCheckpoint
	ApplyRemoteBatch(context.Context, string, []corestate.RemoteSnapshot, time.Time) (corestate.RemoteBatchResult, error)
	UpdatePeerCheckpoints(context.Context, map[string]corestate.PeerCheckpointPatch) (corestate.CommitResult, error)
	PruneRevokedPeerCheckpoints(context.Context, time.Time) error
}

func (driver *GossipDriver) gossipPeerRevoked(peerID string, now time.Time) bool {
	return driver.gossipState != nil && driver.gossipState.IsZoneRevoked(zone.ZonePath(peerID), now)
}

// GossipDriverConfig contains platform-neutral configuration. Resolved bootstrap
// endpoints may be refreshed by the host; identities and policy remain fixed.
// Local socket addresses and platform handles do not belong here.
type GossipDriverConfig struct {
	PeerID           string
	MaxDatagramBytes int
	Limits           corestate.SyncLimits
	Discovery        GossipDiscoveryConfig
	Log              interface {
		Enabled(context.Context, slog.Level) bool
		Handle(context.Context, slog.Record) error
	}
}

func cloneGossipDriverConfig(config GossipDriverConfig) GossipDriverConfig {
	if config.MaxDatagramBytes <= 0 {
		config.MaxDatagramBytes = gossip.DefaultDatagramBudget
	}
	config.Discovery.Bootstrap = cloneBootstrapPeers(config.Discovery.Bootstrap)
	config.Discovery.BootstrapPeers = append([]string(nil), config.Discovery.BootstrapPeers...)
	config.Discovery.SourceOrder = append([]string(nil), config.Discovery.SourceOrder...)
	return config
}

// UpdateGossipBootstrap replaces resolved discovery hints after a host DNS
// refresh. The host must subsequently RefreshGossipDiscovery on its event loop.
// This neither authorizes peers nor changes the configured bootstrap peer IDs.
func (driver *GossipDriver) UpdateGossipBootstrap(peers map[string]*net.UDPAddr) error {
	if driver == nil {
		return ErrGossipDriverStopped
	}
	driver.mu.Lock()
	defer driver.mu.Unlock()
	if driver.stopped {
		return ErrGossipDriverStopped
	}
	driver.gossipConfig.Discovery.Bootstrap = cloneBootstrapPeers(peers)
	return nil
}

func (driver *GossipDriver) logGossip(level slog.Level, event, peerID, phase string, err error, fields map[string]any) {
	driver.logRecord("gossip", level, event, peerID, phase, err, fields)
}

func (driver *GossipDriver) logRecord(component string, level slog.Level, event, peerID, phase string, err error, fields map[string]any) {
	ctx := context.Background()
	driver.mu.RLock()
	log := driver.gossipConfig.Log
	driver.mu.RUnlock()
	if log == nil || !log.Enabled(ctx, level) {
		return
	}
	record := slog.NewRecord(time.Now(), level, event, 0)
	record.AddAttrs(slog.String("component", component))
	if peerID != "" {
		record.AddAttrs(slog.String("peer_id", peerID))
	}
	if phase != "" {
		record.AddAttrs(slog.String("phase", phase))
	}
	if err != nil {
		record.AddAttrs(slog.Any("error", err))
	}
	var quotaErr *gossip.QuotaExceededError
	if errors.As(err, &quotaErr) {
		if fields == nil {
			fields = make(map[string]any)
		}
		fields["quota_requested_bytes"] = quotaErr.RequestedBytes
		fields["quota_requested_objects"] = quotaErr.RequestedObjects
		fields["quota_available_bytes"] = quotaErr.AvailableBytes
		fields["quota_available_objects"] = quotaErr.AvailableObjects
		fields["quota_byte_rate"] = quotaErr.ByteRate
		fields["quota_byte_burst"] = quotaErr.ByteBurst
		fields["quota_object_rate"] = quotaErr.ObjectRate
		fields["quota_object_burst"] = quotaErr.ObjectBurst
		fields["direction"] = quotaErr.Direction
		fields["message_type"] = quotaErr.MessageType
	}
	for key, value := range fields {
		record.AddAttrs(slog.Any(key, value))
	}
	_ = log.Handle(ctx, record)
}

func (driver *GossipDriver) reportGossipIssue(issue GossipExecutionIssue) {
	event := "gossip_effect_failed"
	switch issue.Phase {
	case GossipPhaseApply:
		event = "snapshot_batch_commit_failed"
	case GossipPhaseTimer:
		event = "timer_action_failed"
	case GossipPhasePersistence:
		event = "save_failed"
	}
	driver.logGossip(slog.LevelWarn, event, issue.PeerID, issue.Phase, issue.Err, nil)
}

func (driver *GossipDriver) readGossipCatalog() *corestate.CatalogView {
	if driver == nil || driver.gossipState == nil {
		return nil
	}
	return driver.gossipState.ReadCatalog()
}

// GossipCatalogSummary returns the current committed catalog summary without
// exposing the verified Network back to platform orchestration.
func (driver *GossipDriver) GossipCatalogSummary() *corestate.CatalogSummary {
	catalog := driver.readGossipCatalog()
	if catalog == nil {
		return nil
	}
	return corestate.CatalogSummaryForDigests(catalog.Digests)
}

func (driver *GossipDriver) applyGossipSnapshots(
	ctx context.Context,
	peerID string,
	actions []gossip.ApplySnapshotAction,
) (GossipSnapshotApplyResult, error) {
	defer driver.LogSlowOperation("gossip", "snapshot_apply", time.Now(), driver.PendingEventCount())
	if driver == nil || driver.gossipState == nil {
		return GossipSnapshotApplyResult{}, errors.New("gossip state store is not configured")
	}
	managedZone, available := driver.gossipState.ReadManagedZone()
	if !available {
		return GossipSnapshotApplyResult{}, errors.New("gossip verified state is unavailable")
	}
	selected := make([]gossip.ApplySnapshotAction, 0, len(actions))
	batch := make([]corestate.RemoteSnapshot, 0, len(actions))
	limits := driver.GossipConfig().Limits
	if limits.MaxRecords <= 0 || limits.MaxBytes <= 0 {
		limits = corestate.DefaultSyncLimits()
	}
	for _, action := range actions {
		if action.Snapshot == nil {
			continue
		}
		if action.Snapshot.Zone == managedZone {
			driver.logGossip(slog.LevelDebug, "skipping_own_zone_snapshot", peerID, GossipPhaseApply, nil, map[string]any{"zone": action.Snapshot.Zone})
			continue
		}
		selected = append(selected, action)
		batch = append(batch, corestate.RemoteSnapshot{
			Snapshot: action.Snapshot, ExpectedRoot: append([]byte(nil), action.ExpectedRoot...), Limits: limits,
			RefreshOnRootMismatch: action.RefreshOnRootMismatch,
		})
	}
	if len(batch) == 0 {
		return GossipSnapshotApplyResult{}, nil
	}
	result, err := driver.gossipState.ApplyRemoteBatch(ctx, peerID, batch, driver.schedulerForRead().clock.Now())
	if err != nil {
		return GossipSnapshotApplyResult{}, err
	}
	out := GossipSnapshotApplyResult{NetworkChanged: result.Changes.NetworkChanged}
	for index, action := range selected {
		outcome := corestate.RemoteApplyOutcome{Zone: action.Snapshot.Zone}
		if index < len(result.Outcomes) {
			outcome = result.Outcomes[index]
		} else {
			outcome.Err = errors.New("snapshot apply produced no outcome")
		}
		driver.logGossipSnapshotOutcome(peerID, managedZone, action, outcome)
		out.Events = append(out.Events, &gossip.SnapshotAppliedEvent{PeerID: peerID, Zone: action.Snapshot.Zone, Err: outcome.Err})
	}
	return out, nil
}

func (driver *GossipDriver) logGossipSnapshotOutcome(peerID string, managedZone zone.ZonePath, action gossip.ApplySnapshotAction, outcome corestate.RemoteApplyOutcome) {
	if outcome.AlreadySatisfied {
		driver.logGossip(slog.LevelDebug, "snapshot_already_satisfied", peerID, GossipPhaseApply, nil, map[string]any{"zone": action.Snapshot.Zone})
		return
	}
	if outcome.Err != nil {
		if action.RefreshOnRootMismatch && errors.Is(outcome.Err, corestate.ErrSnapshotRootMismatch) {
			driver.logGossip(slog.LevelDebug, "catalog_changed", peerID, GossipPhaseApply, outcome.Err, map[string]any{"zone": action.Snapshot.Zone})
			return
		}
		driver.logGossip(slog.LevelWarn, "zone_apply_failed", peerID, GossipPhaseApply, outcome.Err, map[string]any{"zone": action.Snapshot.Zone, "reason": gossip.RejectReason(outcome.Err)})
		return
	}
	if outcome.ManagedZoneAdopted {
		driver.logGossip(slog.LevelInfo, "auto_join_adopted", peerID, GossipPhaseApply, nil, map[string]any{"zone": managedZone})
	}
	if outcome.AuthorityRefreshed {
		driver.logGossip(slog.LevelInfo, "managed_zone_authority_refreshed", peerID, GossipPhaseApply, nil, map[string]any{"zone": managedZone})
	}
	if outcome.Result != nil {
		for _, conflict := range outcome.Result.RecordConflicts {
			reason := "previous_hash_mismatch"
			if conflict.CurrentVersion == conflict.IncomingVersion {
				reason = "same_version"
			}
			driver.logGossip(slog.LevelWarn, "record_conflict", peerID, GossipPhaseApply, zone.ErrRecordConflict, map[string]any{
				"zone": action.Snapshot.Zone, "key": conflict.Key, "reason": reason,
				"current_version": conflict.CurrentVersion, "incoming_version": conflict.IncomingVersion,
				"current_hash": fmt.Sprintf("%x", conflict.CurrentHash), "incoming_hash": fmt.Sprintf("%x", conflict.IncomingHash),
			})
		}
	}
	if outcome.Result == nil || (!outcome.Result.NetworkChanged && !outcome.ManagedZoneAdopted && !outcome.AuthorityRefreshed) {
		return
	}
	via := action.Via
	if via == "" {
		via = "event_loop"
	}
	driver.logGossip(slog.LevelInfo, "zone_applied", peerID, GossipPhaseApply, nil, map[string]any{
		"zone": action.Snapshot.Zone, "records": outcome.Result.Records, "delegations": outcome.Result.Delegation, "via": via,
	})
}
