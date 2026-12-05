package proxyclient

import (
	"context"

	"github.com/HiggsNet/photon/internal/photonproxy"
	"github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
)

// GossipPeer reports the configured bootstrap and its latest sync result.
type GossipPeer struct {
	Zone         zone.ZonePath      `json:"zone"`
	Address      string             `json:"address"`
	LastSyncUnix int64              `json:"last_sync_unix"`
	LastFailure  *state.PeerFailure `json:"last_failure,omitempty"`
}

// GossipPeers preserves the bootstrap order used for failover.
func (client *Client) GossipPeers() []GossipPeer {
	checkpoint := client.store.ReadGossipCheckpoint()
	peers := make([]GossipPeer, 0, len(client.config.Bootstraps))
	for _, bootstrap := range client.config.Bootstraps {
		peer := GossipPeer{Zone: bootstrap.Peer, Address: bootstrap.Address}
		if checkpoint != nil {
			result := checkpoint.Peers[bootstrap.Peer.String()]
			peer.LastSyncUnix = result.LastSyncUnix
			peer.LastFailure = result.LastFailure
		}
		peers = append(peers, peer)
	}
	return peers
}

// PathDirectory lists authorized relay and exit hop options.
type PathDirectory = photonproxy.V2PathDirectory

// PathDirectory returns available hops from the verified local directory.
func (client *Client) PathDirectory(ctx context.Context) (PathDirectory, error) {
	if client.ctx.Err() != nil {
		return PathDirectory{}, ErrClosed
	}
	return client.proxy.PathDirectory(ctx)
}

// ValidateRoute checks the path syntax and the public first-hop requirement.
func ValidateRoute(origin zone.ZonePath, route string) error {
	return photonproxy.ValidateV2PublicRoute(origin, route)
}
