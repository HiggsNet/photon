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

type tcpClient struct {
	config  TCPClientConfig
	peers   *peerTable
	quotaMu sync.Mutex
	quotas  *gossip.PeerQuotas
}

func newTCPClient(config TCPClientConfig, peers *peerTable) *tcpClient {
	return &tcpClient{config: config, peers: peers, quotas: gossip.NewPeerQuotas(config.Quota)}
}

type tcpExchangeResult struct {
	addr, path  string
	bytes       int
	unreachable bool
}

func (transport *Transport) exchangeTCP(ctx context.Context, peer string, request *gossip.ObjectPullRequest, bootstrap *tcpSession) (*gossip.ObjectPullResponse, tcpExchangeResult, error) {
	transport.mu.RLock()
	tcp, client := transport.tcp, transport.short
	transport.mu.RUnlock()
	if bootstrap != nil {
		return tcp.exchangeBootstrap(ctx, bootstrap, request)
	}
	if request.Type == gossip.ObjectPullCatalogPage {
		reply, addr, path, err := tcp.exchangeLong(ctx, peer, request, len(request.Cursor)+32)
		return reply, tcpExchangeResult{addr: addr, path: path}, err
	}
	if client == nil || client.config.Discovery == nil {
		return nil, tcpExchangeResult{}, errors.New("gossip object-pull discovery is required")
	}
	if client.config.Client == nil {
		return nil, tcpExchangeResult{}, ErrGossipObjectPullClientRequired
	}

	payload, err := gossip.EncodeObjectPullRequest(request)
	if err != nil {
		return nil, tcpExchangeResult{}, err
	}
	reply, addr, path, err := tcp.exchangeLong(ctx, peer, request, len(payload))
	if path != "" {
		result := tcpExchangeResult{addr: addr, path: path}
		if err == nil {
			result.bytes = encodedObjectPullResponseSize(reply)
			err = client.allowQuota(peer, int64(result.bytes), client.config.Now())
		}
		result.unreachable = isGossipObjectPullUnreachable(err) && !errors.Is(err, errTCPObjectPullAuthentication)
		return reply, result, err
	}
	return client.exchangeShort(ctx, peer, request, len(payload))
}

func (client *tcpClient) exchangeShort(ctx context.Context, peer string, request *gossip.ObjectPullRequest, requestBytes int) (*gossip.ObjectPullResponse, tcpExchangeResult, error) {
	now := client.config.Now()
	input := client.config.Discovery(peer)
	if input.Network == nil {
		return nil, tcpExchangeResult{}, fmt.Errorf("no committed state for peer %s", peer)
	}
	addresses := client.orderAddresses(peer, ResolveGossipObjectPullAddresses(input, peer, now), now)
	if len(addresses) == 0 {
		return nil, tcpExchangeResult{unreachable: true}, fmt.Errorf("no TCP address for peer %s", peer)
	}
	result := tcpExchangeResult{path: "tcp-short"}
	var lastErr error
	for i, addr := range addresses {
		if lastErr = ctx.Err(); lastErr != nil {
			break
		}
		if lastErr = client.allowQuota(peer, int64(requestBytes), client.config.Now()); lastErr != nil {
			break
		}
		result.addr = addr
		deadline, _ := ctx.Deadline()
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(addresses)-i))
		response, err := client.config.Client.Exchange(attempt, addr, request)
		stop()
		if lastErr = ctx.Err(); lastErr != nil {
			break
		}
		responseBytes := encodedObjectPullResponseSize(response)
		result.bytes += responseBytes
		if err != nil {
			lastErr = err
			if !isGossipObjectPullUnreachable(err) {
				break
			}
			client.recordAddress(peer, addr, false)
			continue
		}
		client.recordAddress(peer, addr, true)
		return response, result, client.allowQuota(peer, int64(responseBytes), client.config.Now())
	}
	result.unreachable = isGossipObjectPullUnreachable(lastErr)
	return nil, result, lastErr
}

func (client *tcpClient) orderAddresses(peer string, addresses []string, now time.Time) []string {
	return client.peers.orderTCPAddresses(peer, addresses, now)
}

func (client *tcpClient) recordAddress(peer, address string, success bool) {
	client.peers.recordTCPAddress(peer, address, client.config.Now(), success)
}

func (client *tcpClient) allowQuota(peerID string, bytes int64, now time.Time) error {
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
