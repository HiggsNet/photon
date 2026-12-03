package host

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
)

// objectPullDriver schedules TCP requests for active gossip sessions.
type objectPullDriver struct {
	driver  *GossipDriver
	tcp     *tcpTransport
	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
	jobs    chan objectPullJob
	rounds  map[string]*objectPullRound // host event loop
}

func (pulls *objectPullDriver) start(ctx context.Context, workers, queueSize int) {
	if workers <= 0 {
		workers = DefaultGossipObjectPullWorkers
	}
	if queueSize <= 0 {
		queueSize = DefaultGossipObjectPullBuffer
	}
	pulls.ctx, pulls.cancel = context.WithCancel(ctx)
	pulls.jobs = make(chan objectPullJob, queueSize)
	pulls.rounds = make(map[string]*objectPullRound)
	for range workers {
		pulls.workers.Go(pulls.runWorker)
	}
}

func (pulls *objectPullDriver) stop() {
	if pulls != nil && pulls.cancel != nil {
		pulls.cancel()
		pulls.workers.Wait()
	}
}

func pullGossipZone(
	ctx context.Context,
	action gossip.StartObjectPullAction,
	exchange func(context.Context, string, *gossip.ObjectPullRequest) (*gossip.ObjectPullResponse, tcpExchangeResult, error),
) GossipObjectPullCompletion {
	completion := GossipObjectPullCompletion{PeerID: action.PeerID, Zone: action.Zone}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, gossip.ObjectPullBudget)
	defer cancel()
	request := &gossip.ObjectPullRequest{Type: gossip.ObjectPullZone, Zone: action.Zone}
	reply, result, err := exchange(ctx, action.PeerID, request)
	completion.Addr, completion.Transport, completion.Bytes = result.addr, result.path, result.bytes
	completion.Unreachable = result.unreachable
	if err == nil {
		completion.Snapshot, err = objectPullSnapshot(reply, action.Zone)
	}
	completion.Err = err
	return completion
}

func objectPullSnapshot(response *gossip.ObjectPullResponse, path zone.ZonePath) (*corestate.ZoneSnapshot, error) {
	if response == nil {
		return nil, errors.New("object pull failed: empty response")
	}
	if !response.OK {
		message := response.Error
		if message == "" {
			message = "empty response"
		}
		return nil, fmt.Errorf("object pull failed: %s", message)
	}
	if response.Snapshot == nil {
		return nil, errors.New("object pull returned empty snapshot")
	}
	if response.Snapshot.Zone != path {
		return nil, fmt.Errorf("object pull returned zone %s for request %s", response.Snapshot.Zone, path)
	}
	return response.Snapshot, nil
}
