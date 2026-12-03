package host

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

var ErrGossipObjectPullClientRequired = errors.New("gossip object-pull client is required")

// GossipObjectPullClient exchanges short TCP requests using platform socket I/O.
type GossipObjectPullClient interface {
	Exchange(context.Context, string, *gossip.ObjectPullRequest) (*gossip.ObjectPullResponse, error)
}

type TCPClientConfig struct {
	Client    GossipObjectPullClient
	Discovery func(peerID string) GossipDiscoveryInput
	Now       func() time.Time
	Quota     gossip.QuotaConfig
}

// TCPObjectPullClient exchanges short TCP requests without starting workers.
type TCPObjectPullClient struct {
	config  TCPClientConfig
	peers   *peerTable
	quotaMu sync.Mutex
	quotas  *gossip.PeerQuotas
}

func NewTCPObjectPullClient(config TCPClientConfig) *TCPObjectPullClient {
	return newTCPClient(config, &peerTable{})
}

func newTCPClient(config TCPClientConfig, peers *peerTable) *TCPObjectPullClient {
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Quota.ByteRate <= 0 {
		config.Quota = gossip.QuotaConfig{ByteRate: 8 << 20, ByteBurst: 8 << 20, ObjectRate: 16, ObjectBurst: 16}
	}
	return &TCPObjectPullClient{config: config, peers: peers, quotas: gossip.NewPeerQuotas(config.Quota)}
}

func (client *TCPObjectPullClient) PullObject(ctx context.Context, action gossip.StartObjectPullAction) GossipObjectPullCompletion {
	return pullGossipZone(ctx, action, func(ctx context.Context, peer string, request *gossip.ObjectPullRequest) (*gossip.ObjectPullResponse, tcpExchangeResult, error) {
		size, err := client.requestSize(request)
		if err != nil {
			return nil, tcpExchangeResult{}, err
		}
		return client.exchangeShort(ctx, peer, request, size)
	})
}

func (client *TCPObjectPullClient) requestSize(request *gossip.ObjectPullRequest) (int, error) {
	if client == nil || client.config.Discovery == nil {
		return 0, errors.New("gossip object-pull discovery is required")
	}
	if client.config.Client == nil {
		return 0, ErrGossipObjectPullClientRequired
	}
	payload, err := gossip.EncodeObjectPullRequest(request)
	return len(payload), err
}

type tcpExchangeResult struct {
	addr, path  string
	bytes       int
	unreachable bool
}

func (tcp *tcpTransport) exchangeTCP(ctx context.Context, peer string, request *gossip.ObjectPullRequest, bootstrap *tcpSession) (*gossip.ObjectPullResponse, tcpExchangeResult, error) {
	if bootstrap != nil {
		return tcp.exchangeBootstrap(ctx, bootstrap, request)
	}
	if request.Type == gossip.ObjectPullCatalogPage {
		reply, addr, path, err := tcp.exchangeLong(ctx, peer, request, len(request.Cursor)+32)
		return reply, tcpExchangeResult{addr: addr, path: path}, err
	}
	client := tcp.short
	size, err := client.requestSize(request)
	if err != nil {
		return nil, tcpExchangeResult{}, err
	}
	reply, addr, path, err := tcp.exchangeLong(ctx, peer, request, size)
	if path != "" {
		result := tcpExchangeResult{addr: addr, path: path}
		if err == nil {
			result.bytes = encodedObjectPullResponseSize(reply)
			err = client.allowQuota(peer, int64(result.bytes), client.config.Now())
		}
		result.unreachable = isGossipObjectPullUnreachable(err) && !errors.Is(err, errTCPObjectPullAuthentication)
		return reply, result, err
	}
	return client.exchangeShort(ctx, peer, request, size)
}

func (client *TCPObjectPullClient) exchangeShort(ctx context.Context, peer string, request *gossip.ObjectPullRequest, requestBytes int) (*gossip.ObjectPullResponse, tcpExchangeResult, error) {
	input := client.config.Discovery(peer)
	if input.Network == nil {
		return nil, tcpExchangeResult{}, fmt.Errorf("no committed state for peer %s", peer)
	}
	now := client.config.Now
	addresses := client.peers.tcpAddresses(input, peer, now())
	if len(addresses) == 0 {
		return nil, tcpExchangeResult{unreachable: true}, fmt.Errorf("no TCP address for peer %s", peer)
	}
	result := tcpExchangeResult{path: "tcp-short"}
	var responseBytes int
	reply, err := tryTCPAddresses(ctx, client.peers, peer, addresses, now, func(attempt context.Context, addr string) (*gossip.ObjectPullResponse, error) {
		if err := client.allowQuota(peer, int64(requestBytes), now()); err != nil {
			return nil, err
		}
		result.addr = addr
		response, err := client.config.Client.Exchange(attempt, addr, request)
		if canceled := ctx.Err(); canceled != nil {
			return nil, canceled
		}
		responseBytes = encodedObjectPullResponseSize(response)
		result.bytes += responseBytes
		return response, err
	}, isGossipObjectPullUnreachable)
	if err != nil {
		result.unreachable = isGossipObjectPullUnreachable(err)
		return nil, result, err
	}
	return reply, result, client.allowQuota(peer, int64(responseBytes), now())
}

// The caller supplies a total deadline and decides which failures warrant
// trying another address.
func tryTCPAddresses[T any](ctx context.Context, peers *peerTable, peer string, addresses []string, now func() time.Time,
	exchange func(context.Context, string) (T, error), retry func(error) bool) (result T, err error) {
	deadline, _ := ctx.Deadline()
	for i, addr := range addresses {
		if err = ctx.Err(); err != nil {
			break
		}
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(addresses)-i))
		result, err = exchange(attempt, addr)
		stop()
		if canceled := ctx.Err(); err != nil && canceled != nil {
			return result, canceled
		}
		if err != nil && !retry(err) {
			break
		}
		peers.recordTCPAddress(peer, addr, now(), err == nil)
		if err == nil {
			break
		}
	}
	return result, err
}

func (client *TCPObjectPullClient) allowQuota(peerID string, bytes int64, now time.Time) error {
	client.quotaMu.Lock()
	defer client.quotaMu.Unlock()
	return client.quotas.Allow(peerID, bytes, 1, now)
}

func encodedObjectPullResponseSize(response *gossip.ObjectPullResponse) int {
	if response == nil {
		return 0
	}
	data, err := gossip.EncodeObjectPullResponse(response)
	if err != nil {
		return 0
	}
	return len(data)
}

func isGossipObjectPullUnreachable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
