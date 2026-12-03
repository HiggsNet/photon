package host

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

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
	catalog       *catalogPullRequest // current catalog request, owned by the host event loop
	tcpIdleBudget time.Duration       // set when the round is created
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

// submitGossipPullJob admits a job owned by a session without blocking the event loop.
func (driver *GossipDriver) submitGossipPullJob(session *gossip.SyncSession, job objectPullJob) error {
	driver.mu.RLock()
	defer driver.mu.RUnlock()
	if driver.stopped {
		return ErrGossipDriverStopped
	}
	pulls := driver.objectPull
	if pulls == nil || pulls.jobs == nil {
		return ErrObjectPullDriverRequired
	}
	peerID := job.action.PeerID
	if job.catalog != nil {
		peerID = job.catalog.peerID
	}
	if session == nil || session.PeerID != peerID {
		return errGossipSessionNotFound
	}
	round := pulls.rounds[peerID]
	if round == nil {
		ctx, cancel := context.WithCancel(pulls.ctx)
		round = &objectPullRound{session: session, ctx: ctx, cancel: cancel,
			tcpIdleBudget: gossip.ObjectPullBudget + 3*session.EstimatedRTT(),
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

func (pulls *objectPullDriver) round(peerID string) *objectPullRound {
	if pulls == nil {
		return nil
	}
	return pulls.rounds[peerID]
}

func (pulls *objectPullDriver) cancelRound(peerID string) {
	if round := pulls.round(peerID); round != nil && round.stop() {
		delete(pulls.rounds, peerID)
	}
}

func (pulls *objectPullDriver) draining(peerID string) bool {
	round := pulls.round(peerID)
	return round != nil && round.ctx.Err() != nil
}

func (pulls *objectPullDriver) bootstrapOnly(peerID string) bool {
	round := pulls.round(peerID)
	return round != nil && round.bootstrapOnly
}

// acceptCompletion checks the pull lifecycle and retires canceled work once
// its workers have drained. The host matches the result to its sync request.
func (pulls *objectPullDriver) acceptCompletion(round *objectPullRound) (accepted, drained bool) {
	peerID := round.session.PeerID
	if pulls.round(peerID) != round {
		return false, false
	}
	if round.ctx.Err() != nil {
		round.mu.Lock()
		drained := round.running == 0
		round.mu.Unlock()
		if drained {
			delete(pulls.rounds, peerID)
		}
		return false, drained
	}
	return true, false
}

func (pulls *objectPullDriver) runWorker() {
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
				event = GossipEvent{pullRound: job.round, tcpCatalog: pulls.pullCatalog(job.round, job.catalog)}
			} else {
				event = pulls.pullObject(job)
			}
			job.round.end()
			select {
			case pulls.driver.completions <- event:
			case <-pulls.ctx.Done():
				return
			}
		}
	}
}

func (pulls *objectPullDriver) pullObject(job objectPullJob) GossipEvent {
	action, pullCtx := job.action, job.round.ctx
	pulls.driver.observeObjectPullAttempt(action.PeerID, action.Zone, pulls.tcp.now())
	bootstrap := job.round.bootstrapConnection()
	completion := GossipObjectPullCompletion{PeerID: action.PeerID, Zone: action.Zone}
	if job.round.bootstrapOnly && bootstrap == nil {
		completion.Err = errTCPObjectPullDisconnected
	} else {
		ctx, cancel := context.WithTimeout(pullCtx, gossip.LongObjectPullBudget)
		defer cancel()
		completion = pullGossipZone(ctx, action, func(ctx context.Context, peer string, request *gossip.ObjectPullRequest) (*gossip.ObjectPullResponse, tcpExchangeResult, error) {
			return pulls.tcp.exchangeTCP(ctx, peer, request, bootstrap, job.round.tcpIdleBudget)
		})
	}
	if pullCtx.Err() == nil {
		pulls.driver.observeObjectPullResult(completion, pulls.tcp.now())
	}
	pulls.driver.logGossip(slog.LevelDebug, "worker_done", completion.PeerID, GossipPhaseObjectPull, completion.Err, map[string]any{
		"zone": completion.Zone, "addr": completion.Addr, "transport": completion.Transport, "bytes": completion.Bytes, "ok": completion.Err == nil,
	})
	return GossipEvent{Value: &gossip.ObjectPullResultEvent{
		PeerID: completion.PeerID, Zone: completion.Zone,
		Snapshot: completion.Snapshot, Err: completion.Err,
		Unreachable: completion.Unreachable,
	}, pullRound: job.round}
}

func (driver *GossipDriver) pulls() *objectPullDriver {
	driver.mu.RLock()
	defer driver.mu.RUnlock()
	return driver.objectPull
}
