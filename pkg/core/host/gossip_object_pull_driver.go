package host

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
)

var ErrGossipObjectPullClientRequired = errors.New("gossip object-pull client is required")

// GossipObjectPullClient is the injected outbound stream-exchange capability.
// Platform implementations own dial, connection deadlines and socket I/O.
type GossipObjectPullClient interface {
	Exchange(context.Context, string, *gossip.ObjectPullRequest) (*gossip.ObjectPullResponse, error)
}

type TCPClientConfig struct {
	Client    GossipObjectPullClient
	Discovery func(peerID string) GossipDiscoveryInput
	Now       func() time.Time
	Quota     gossip.QuotaConfig
}

// ObjectPullDriver schedules TCP requests and validates their responses.
type ObjectPullDriver struct {
	transport      *Transport
	ctx            context.Context
	cancel         context.CancelFunc
	workers        sync.WaitGroup
	jobs           chan objectPullJob
	completions    chan<- Event
	rounds         map[string]*objectPullRound // host event loop
	source         gossip.ObjectPullSource
	catalog        func(string, int) (*corestate.CatalogPage, error)
	datagramBudget func() int
	now            func() time.Time
	log            func(slog.Level, string, string, string, error, map[string]any)
	observeAttempt func(string, zone.ZonePath, time.Time)
	observeResult  func(GossipObjectPullCompletion, time.Time)
}

func NewObjectPullDriver(config TCPClientConfig) *ObjectPullDriver {
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Quota.ByteRate <= 0 {
		config.Quota = gossip.QuotaConfig{ByteRate: 8 << 20, ByteBurst: 8 << 20, ObjectRate: 16, ObjectBurst: 16}
	}
	transport := &Transport{}
	transport.short = newTCPClient(config, &transport.peers)
	return &ObjectPullDriver{transport: transport}
}

func (pulls *ObjectPullDriver) start(ctx context.Context, transport *Transport, completions chan<- Event, workers, queueSize int) {
	if workers <= 0 {
		workers = DefaultGossipObjectPullWorkers
	}
	if queueSize <= 0 {
		queueSize = DefaultGossipObjectPullBuffer
	}
	pulls.ctx, pulls.cancel = context.WithCancel(ctx)
	pulls.transport, pulls.completions = transport, completions
	pulls.jobs = make(chan objectPullJob, queueSize)
	pulls.rounds = make(map[string]*objectPullRound)
	for range workers {
		pulls.workers.Go(pulls.runWorker)
	}
}

func (pulls *ObjectPullDriver) stop() {
	if pulls != nil && pulls.cancel != nil {
		pulls.cancel()
		pulls.workers.Wait()
	}
}

func (pulls *ObjectPullDriver) PullObject(ctx context.Context, action gossip.StartObjectPullAction) GossipObjectPullCompletion {
	return pulls.pullZone(ctx, action, nil)
}

func (pulls *ObjectPullDriver) pullZone(ctx context.Context, action gossip.StartObjectPullAction, bootstrap *tcpSession) GossipObjectPullCompletion {
	completion := GossipObjectPullCompletion{PeerID: action.PeerID, Zone: action.Zone}
	if pulls == nil || pulls.transport == nil {
		completion.Err = ErrObjectPullDriverRequired
		return completion
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, gossip.ObjectPullBudget)
	defer cancel()
	request := &gossip.ObjectPullRequest{Type: gossip.ObjectPullZone, Zone: action.Zone}
	reply, result, err := pulls.transport.exchangeTCP(ctx, action.PeerID, request, bootstrap)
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
