package host

import (
	"maps"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

// transportPeer carries both paths for the same peer identity.
type transportPeer struct {
	udp          *gossip.UDPPeer
	tcp          *tcpPeer
	tcpAddresses map[string]tcpAddressHealth
}

type tcpAddressHealth struct {
	at      time.Time
	success bool
}

const (
	tcpAddressTTL     = 2 * time.Minute
	tcpAddressBackoff = 30 * time.Second
)

// The table protects membership. Each transport serializes its own path state.
type peerTable struct {
	mu                  sync.RWMutex
	peers               map[string]*transportPeer
	nextTCPAddressPrune time.Time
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
		return peer.tcp
	}
	return nil
}

func (table *peerTable) tcpPeers() map[string]*tcpPeer {
	table.mu.RLock()
	defer table.mu.RUnlock()
	tcp := make(map[string]*tcpPeer, len(table.peers))
	for id, peer := range table.peers {
		if peer.tcp != nil {
			tcp[id] = peer.tcp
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
		peer.tcp = tcp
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
	if peer.udp == nil && peer.tcp == nil && len(peer.tcpAddresses) == 0 {
		delete(table.peers, id)
	}
}

func (table *peerTable) tcpAddresses(input GossipDiscoveryInput, id string, now time.Time) []string {
	addresses := ResolveGossipObjectPullAddresses(input, id, now)
	table.mu.RLock()
	peer := table.peers[id]
	if peer == nil || len(peer.tcpAddresses) == 0 || len(addresses) < 2 {
		table.mu.RUnlock()
		return addresses
	}
	var ranked [3][]string
	for _, addr := range addresses {
		rank := 1
		switch health := peer.tcpAddresses[addr]; {
		case health.success && !health.at.IsZero() && now.Sub(health.at) < tcpAddressTTL:
			rank = 0
		case !health.success && !health.at.IsZero() && now.Sub(health.at) < tcpAddressBackoff:
			rank = 2
		}
		ranked[rank] = append(ranked[rank], addr)
	}
	table.mu.RUnlock()
	addresses = addresses[:0]
	for _, group := range ranked {
		addresses = append(addresses, group...)
	}
	return addresses
}

func (table *peerTable) recordTCPAddress(id, address string, now time.Time, success bool) {
	table.mu.Lock()
	defer table.mu.Unlock()
	if !now.Before(table.nextTCPAddressPrune) {
		table.nextTCPAddressPrune = now.Add(tcpAddressTTL / 2)
		for peerID, peer := range table.peers {
			maps.DeleteFunc(peer.tcpAddresses, func(_ string, health tcpAddressHealth) bool {
				return now.Sub(health.at) >= tcpAddressTTL
			})
			table.prune(peerID, peer)
		}
	}
	peer := table.ensure(id)
	if peer.tcpAddresses == nil {
		peer.tcpAddresses = make(map[string]tcpAddressHealth)
	}
	peer.tcpAddresses[address] = tcpAddressHealth{at: now, success: success}
}
