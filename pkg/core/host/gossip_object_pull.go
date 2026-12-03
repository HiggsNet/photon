package host

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
)

const (
	DefaultGossipObjectPullWorkers = 4
	DefaultGossipObjectPullBuffer  = 64
)

var (
	ErrObjectPullDriverRequired  = errors.New("gossip object-pull driver is required")
	ErrGossipObjectPullQueueFull = errors.New("gossip object-pull queue full")
)

// GossipObjectPullCompletion is the platform-neutral result returned by an
// object-pull controller. GossipDriver owns its conversion to an FSM event and the
// queue backpressure contract.
type GossipObjectPullCompletion struct {
	PeerID      string
	Zone        zone.ZonePath
	Addr        string
	Transport   string
	Bytes       int
	Unreachable bool
	Snapshot    *corestate.ZoneSnapshot
	Err         error
}

type objectPullRound struct {
	session       *gossip.SyncSession
	ctx           context.Context
	cancel        context.CancelFunc
	mu            sync.Mutex // serializes admission with round cancellation
	running       int
	catalog       *catalogPullRequest // accessed only by the driver event loop
	bootstrapOnly bool
	bootstrap     *tcpSession // guarded by mu
}

func (round *objectPullRound) bootstrapConnection() *tcpSession {
	round.mu.Lock()
	defer round.mu.Unlock()
	return round.bootstrap
}

func (round *objectPullRound) begin() bool {
	round.mu.Lock()
	defer round.mu.Unlock()
	if round.ctx.Err() != nil {
		return false
	}
	round.running++
	return true
}

func (round *objectPullRound) end() {
	round.mu.Lock()
	defer round.mu.Unlock()
	round.running--
}

func (round *objectPullRound) stop() (drained bool) {
	round.mu.Lock()
	defer round.mu.Unlock()
	round.cancel()
	return round.running == 0
}

type objectPullJob struct {
	action  gossip.StartObjectPullAction
	catalog *catalogPullRequest
	round   *objectPullRound
}

// submitGossipObjectPull admits a job owned by a session without blocking the event loop.
func (driver *GossipDriver) submitGossipObjectPull(session *gossip.SyncSession, action gossip.StartObjectPullAction) error {
	return driver.submitGossipPullJob(session, action.PeerID, objectPullJob{action: action})
}

func (driver *GossipDriver) submitGossipPullJob(session *gossip.SyncSession, peerID string, job objectPullJob) error {
	driver.mu.RLock()
	defer driver.mu.RUnlock()
	if driver.stopped {
		return ErrGossipDriverStopped
	}
	return driver.objectPull.submit(session, peerID, job)
}

func (pulls *ObjectPullDriver) submit(session *gossip.SyncSession, peerID string, job objectPullJob) error {
	if pulls == nil || pulls.jobs == nil {
		return ErrObjectPullDriverRequired
	}
	if session == nil || session.PeerID != peerID {
		return errGossipSessionNotFound
	}
	round := pulls.rounds[peerID]
	if round == nil {
		ctx, cancel := context.WithCancel(pulls.ctx)
		round = &objectPullRound{session: session, ctx: ctx, cancel: cancel,
			bootstrapOnly: job.catalog != nil && job.catalog.bootstrap}
		pulls.rounds[peerID] = round
	}
	job.round = round
	select {
	case pulls.jobs <- job:
		if job.catalog != nil {
			round.catalog = job.catalog
		}
		return nil
	default:
		return ErrGossipObjectPullQueueFull
	}
}

func (pulls *ObjectPullDriver) round(peerID string) *objectPullRound {
	if pulls == nil {
		return nil
	}
	return pulls.rounds[peerID]
}

func (pulls *ObjectPullDriver) cancelRound(peerID string) {
	if round := pulls.round(peerID); round != nil && round.stop() {
		delete(pulls.rounds, peerID)
	}
}

func (driver *GossipDriver) gossipObjectPullDraining(peerID string) bool {
	round := driver.pulls().round(peerID)
	return round != nil && round.ctx.Err() != nil
}

// completeGossipObjectPull runs on the event loop after the worker releases
// its TCP slot. Stale results only acknowledge that a job has drained.
func (driver *GossipDriver) completeGossipObjectPull(round *objectPullRound) bool {
	peerID := round.session.PeerID
	if driver.pulls().round(peerID) != round {
		return false
	}
	if round.ctx.Err() != nil {
		round.mu.Lock()
		drained := round.running == 0
		round.mu.Unlock()
		if drained {
			delete(driver.pulls().rounds, peerID)
			driver.startDeferredGossipSession(peerID)
		}
		return false
	}
	return driver.Gossip.Session(peerID) == round.session
}

func (pulls *ObjectPullDriver) runWorker() {
	for {
		select {
		case <-pulls.ctx.Done():
			return
		case job := <-pulls.jobs:
			if !job.round.begin() {
				continue
			}
			var event GossipEvent
			if job.catalog != nil {
				event = GossipEvent{Value: pulls.pullCatalog(job.round, job.catalog), pullRound: job.round, tcpCatalog: job.catalog}
			} else {
				event = pulls.pullObject(job)
			}
			job.round.end()
			select {
			case pulls.completions <- event:
			case <-pulls.ctx.Done():
				return
			}
		}
	}
}

func (pulls *ObjectPullDriver) pullObject(job objectPullJob) GossipEvent {
	action, pullCtx := job.action, job.round.ctx
	now := pulls.now()
	pulls.observeAttempt(action.PeerID, action.Zone, now)
	bootstrap := job.round.bootstrapConnection()
	completion := GossipObjectPullCompletion{PeerID: action.PeerID, Zone: action.Zone}
	if job.round.bootstrapOnly && bootstrap == nil {
		completion.Err = errTCPObjectPullDisconnected
	} else {
		completion = pulls.pullZone(pullCtx, action, bootstrap)
	}
	if pullCtx.Err() == nil {
		pulls.observeResult(completion, pulls.now())
	}
	pulls.log(slog.LevelDebug, "worker_done", completion.PeerID, GossipPhaseObjectPull, completion.Err, map[string]any{
		"zone": completion.Zone, "addr": completion.Addr, "transport": completion.Transport, "bytes": completion.Bytes, "ok": completion.Err == nil,
	})
	return GossipEvent{Value: &gossip.ObjectPullResultEvent{
		PeerID: completion.PeerID, Zone: completion.Zone,
		Snapshot: completion.Snapshot, Err: completion.Err,
		Unreachable: completion.Unreachable,
	}, pullRound: job.round}
}

func (driver *GossipDriver) pulls() *ObjectPullDriver {
	driver.mu.RLock()
	defer driver.mu.RUnlock()
	return driver.objectPull
}
