package host

import (
	"context"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

// Transport owns Gossip's UDP socket and TCP connections.
type Transport struct {
	mu         sync.RWMutex
	stopped    bool
	udp        *gossip.UDPTransport
	receiver   datagramReceiver
	cancelUDP  context.CancelFunc
	udpWorkers sync.WaitGroup
	tcp        *tcpTransport
	short      *tcpClient
	peers      peerTable
}

func (transport *Transport) UDP() *gossip.UDPTransport {
	if transport == nil {
		return nil
	}
	transport.mu.RLock()
	defer transport.mu.RUnlock()
	return transport.udp
}

func (transport *Transport) tcpForRead() *tcpTransport {
	transport.mu.RLock()
	defer transport.mu.RUnlock()
	return transport.tcp
}

func (transport *Transport) stop() {
	transport.mu.Lock()
	transport.stopped = true
	tcp, cancelUDP := transport.tcp, transport.cancelUDP
	transport.mu.Unlock()
	if cancelUDP != nil {
		cancelUDP()
	}
	tcp.stop()
	transport.udpWorkers.Wait()
}

func (transport *Transport) refreshPeers(input GossipDiscoveryInput, plan GossipDiscoveryPlan, now time.Time) {
	ApplyGossipDiscoveryPlan(transport.UDP(), plan)
	if tcp := transport.tcpForRead(); tcp != nil {
		tcp.refresh(input.verifiedRevision, plan.Revoked)
		tcp.discoverPeers(input, now)
	}
}

func (transport *Transport) revokePeer(peerID string) {
	if udp := transport.UDP(); udp != nil {
		udp.RemovePeer(peerID)
	}
	transport.tcpForRead().revoke(peerID)
}
