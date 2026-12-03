package host

import (
	"sort"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

// transportPeer carries both paths for the same peer identity.
type transportPeer struct {
	udp *gossip.UDPPeer
	tcp tcpPeerState
}

type tcpPeerState struct {
	connections *tcpPeer
	addresses   map[string]tcpAddressHealth
}

type tcpAddressHealth struct{ success, failure time.Time }

const (
	tcpAddressTTL     = 2 * time.Minute
	tcpAddressBackoff = 30 * time.Second
)

// The table protects membership. Each transport serializes its own path state.
type peerTable struct {
	mu    sync.RWMutex
	peers map[string]*transportPeer
}

func (table *peerTable) UDPPeer(id string) *gossip.UDPPeer {
	table.mu.RLock()
	defer table.mu.RUnlock()
	if peer := table.peers[id]; peer != nil {
		return peer.udp
	}
	return nil
}

func (table *peerTable) UDPPeers() map[string]*gossip.UDPPeer {
	table.mu.RLock()
	defer table.mu.RUnlock()
	udp := make(map[string]*gossip.UDPPeer, len(table.peers))
	for id, peer := range table.peers {
		if peer.udp != nil {
			udp[id] = peer.udp
		}
	}
	return udp
}

func (table *peerTable) SetUDPPeer(id string, udp *gossip.UDPPeer) {
	table.mu.Lock()
	defer table.mu.Unlock()
	peer := table.peers[id]
	if udp != nil {
		peer = table.ensure(id)
	}
	if peer != nil {
		peer.udp = udp
		table.prune(id, peer)
	}
}

func (table *peerTable) clearUDP() {
	table.mu.Lock()
	defer table.mu.Unlock()
	for id, peer := range table.peers {
		peer.udp = nil
		table.prune(id, peer)
	}
}

func (table *peerTable) tcpPeer(id string) *tcpPeer {
	table.mu.RLock()
	defer table.mu.RUnlock()
	if peer := table.peers[id]; peer != nil {
		return peer.tcp.connections
	}
	return nil
}

func (table *peerTable) tcpPeers() map[string]*tcpPeer {
	table.mu.RLock()
	defer table.mu.RUnlock()
	tcp := make(map[string]*tcpPeer, len(table.peers))
	for id, peer := range table.peers {
		if peer.tcp.connections != nil {
			tcp[id] = peer.tcp.connections
		}
	}
	return tcp
}

func (table *peerTable) setTCP(id string, tcp *tcpPeer) {
	table.mu.Lock()
	defer table.mu.Unlock()
	peer := table.peers[id]
	if tcp != nil {
		peer = table.ensure(id)
	}
	if peer != nil {
		peer.tcp.connections = tcp
		table.prune(id, peer)
	}
}

func (table *peerTable) ensure(id string) *transportPeer {
	if table.peers == nil {
		table.peers = make(map[string]*transportPeer)
	}
	peer := table.peers[id]
	if peer == nil {
		peer = &transportPeer{}
		table.peers[id] = peer
	}
	return peer
}

func (table *peerTable) prune(id string, peer *transportPeer) {
	if peer.udp == nil && peer.tcp.connections == nil && len(peer.tcp.addresses) == 0 {
		delete(table.peers, id)
	}
}

func (table *peerTable) orderTCPAddresses(id string, addresses []string, now time.Time) []string {
	table.mu.Lock()
	defer table.mu.Unlock()
	for peerID, peer := range table.peers {
		for addr, health := range peer.tcp.addresses {
			if now.Sub(health.success) >= tcpAddressTTL && now.Sub(health.failure) >= tcpAddressTTL {
				delete(peer.tcp.addresses, addr)
			}
		}
		table.prune(peerID, peer)
	}
	peer := table.peers[id]
	if peer == nil {
		return addresses
	}
	rank := func(addr string) int {
		health := peer.tcp.addresses[addr]
		if !health.failure.IsZero() && now.Sub(health.failure) < tcpAddressBackoff {
			return 2
		}
		if !health.success.IsZero() && now.Sub(health.success) < tcpAddressTTL {
			return 0
		}
		return 1
	}
	sort.SliceStable(addresses, func(i, j int) bool { return rank(addresses[i]) < rank(addresses[j]) })
	return addresses
}

func (table *peerTable) recordTCPAddress(id, address string, now time.Time, success bool) {
	table.mu.Lock()
	defer table.mu.Unlock()
	peer := table.ensure(id)
	if peer.tcp.addresses == nil {
		peer.tcp.addresses = make(map[string]tcpAddressHealth)
	}
	if success {
		peer.tcp.addresses[address] = tcpAddressHealth{success: now}
	} else {
		peer.tcp.addresses[address] = tcpAddressHealth{failure: now}
	}
}
