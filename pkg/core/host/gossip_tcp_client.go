package host

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

var ErrGossipObjectPullClientRequired = errors.New("gossip object-pull client is required")

const DefaultTCPDialTimeout = 1500 * time.Millisecond

// GossipObjectPullClient exchanges short TCP requests and reports received
// frame and quota sizes on the response.
type GossipObjectPullClient interface {
	Exchange(context.Context, string, *gossip.ObjectPullRequest) (*gossip.ObjectPullResponse, error)
}

// ShortTCPClient exchanges one request per connection. A nil Dial uses the
// system dialer. Platforms with interface routing can supply their own dialer.
type ShortTCPClient struct{ Dial TCPDial }

func (client ShortTCPClient) Exchange(ctx context.Context, addr string, request *gossip.ObjectPullRequest) (*gossip.ObjectPullResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	dial := client.Dial
	if dial == nil {
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, DefaultTCPDialTimeout)
	conn, err := dial(dialCtx, addr)
	cancel()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline := time.Now().Add(3 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	return gossip.ExchangeObjectPull(conn, request)
}

type TCPClientConfig struct {
	Client    GossipObjectPullClient
	Discovery func(peerID string) GossipDiscoveryInput
	Now       func() time.Time
	Quota     gossip.QuotaConfig
	// PaceQuota lets a bounded sync wait for quota instead of failing on bursts.
	PaceQuota bool
}

// TCPObjectPullClient exchanges short TCP requests without starting workers.
type TCPObjectPullClient struct {
	config TCPClientConfig
	peers  *peerTable
	quotas *gossip.PeerQuotas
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

func (tcp *tcpTransport) exchangeTCP(ctx context.Context, peer string, request *gossip.ObjectPullRequest, bootstrap *tcpSession, idleBudget time.Duration) (*gossip.ObjectPullResponse, tcpExchangeResult, error) {
	if bootstrap != nil {
		return tcp.exchangeBootstrap(ctx, bootstrap, request, idleBudget)
	}
	if request.Type == gossip.ObjectPullCatalogPage {
		reply, addr, path, err := tcp.exchangeLong(ctx, peer, request, len(request.Cursor)+32, idleBudget)
		result := tcpExchangeResult{addr: addr, path: path}
		if err == nil && path != "" && tcp.short.config.PaceQuota {
			err = tcp.short.accountResponse(ctx, peer, reply, &result, time.Now())
		}
		return reply, result, err
	}
	client := tcp.short
	size, err := client.requestSize(request)
	if err != nil {
		return nil, tcpExchangeResult{}, err
	}
	reply, addr, path, err := tcp.exchangeLong(ctx, peer, request, size, idleBudget)
	if path != "" {
		result := tcpExchangeResult{addr: addr, path: path}
		if err == nil {
			err = client.accountResponse(ctx, peer, reply, &result, client.config.Now())
		}
		result.unreachable = isGossipObjectPullUnreachable(err) && !errors.Is(err, errTCPObjectPullAuthentication)
		return reply, result, err
	}
	return client.exchangeShort(ctx, peer, request, size)
}

func (client *TCPObjectPullClient) exchangeShort(ctx context.Context, peer string, request *gossip.ObjectPullRequest, requestBytes int) (*gossip.ObjectPullResponse, tcpExchangeResult, error) {
	ctx, cancel := context.WithTimeout(ctx, gossip.ObjectPullBudget)
	defer cancel()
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
	reply, err := tryTCPAddresses(ctx, client.peers, peer, addresses, now, func(attempt context.Context, addr string) (*gossip.ObjectPullResponse, error) {
		if err := client.accountRequest(attempt, peer, int64(requestBytes), now()); err != nil {
			return nil, err
		}
		result.addr = addr
		response, err := client.config.Client.Exchange(attempt, addr, request)
		if canceled := ctx.Err(); canceled != nil {
			return nil, canceled
		}
		if err != nil && response != nil {
			result.bytes += response.FrameBytes
		}
		return response, err
	}, isGossipObjectPullUnreachable)
	if err != nil {
		result.unreachable = isGossipObjectPullUnreachable(err)
		return nil, result, err
	}
	err = client.accountResponse(ctx, peer, reply, &result, now())
	return reply, result, err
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

func (client *TCPObjectPullClient) accountRequest(ctx context.Context, peerID string, bytes int64, now time.Time) error {
	if client.config.PaceQuota {
		// Reserve both object charges before writing, so a completed response
		// cannot exhaust the object allowance while another request is in flight.
		return client.quotas.Wait(ctx, peerID, bytes, 2)
	}
	return client.quotas.Allow(peerID, bytes, 1, now)
}

func (client *TCPObjectPullClient) accountResponse(ctx context.Context, peer string, response *gossip.ObjectPullResponse, result *tcpExchangeResult, now time.Time) error {
	var quotaBytes int
	if response != nil {
		result.bytes += response.FrameBytes
		quotaBytes = response.QuotaBytes
	}
	if client.config.PaceQuota {
		return client.quotas.Wait(ctx, peer, int64(quotaBytes), 0)
	}
	return client.quotas.Allow(peer, int64(quotaBytes), 1, now)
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
