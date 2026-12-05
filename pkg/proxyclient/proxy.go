package proxyclient

import (
	"context"
	"errors"
	"net"

	"github.com/HiggsNet/photon/internal/photonproxy"
	"github.com/HiggsNet/photon/pkg/routing"
	"github.com/HiggsNet/photon/pkg/service"
	"github.com/HiggsNet/photon/pkg/transport/ipsec"
)

// ConnectivityResult reports the outcome of a single HTTPS connectivity check.
type ConnectivityResult = photonproxy.V2ProbeResult

// ProbeConnectivity tests a saved path using the client's underlay callbacks.
func (client *Client) ProbeConnectivity(ctx context.Context, route string) ConnectivityResult {
	return client.proxy.ProbeConnectivity(ctx, route, client.config.DialContext, client.config.LookupNetIP)
}

// DialContext opens a Photon Proxy v2 TCP connection over the specified path.
// The route starts with h24 or h26 and the target is host:port.
func (client *Client) DialContext(ctx context.Context, route, target string) (net.Conn, error) {
	if client.ctx.Err() != nil {
		return nil, ErrClosed
	}
	return client.proxy.DialContext(ctx, route, target)
}

// ListenPacket opens a Photon Proxy v2 UDP association over the specified path.
// Remote destinations are supplied as UDP addresses to WriteTo.
func (client *Client) ListenPacket(ctx context.Context, route string) (net.PacketConn, error) {
	if client.ctx.Err() != nil {
		return nil, ErrClosed
	}
	return client.proxy.ListenPacket(ctx, route)
}

func (client *Client) readProxyDirectory(ctx context.Context, request service.ProxyReadRequest) (service.ProxyReadResponse, error) {
	const epoch = "local-proxy-client"
	if err := ctx.Err(); err != nil {
		return service.ProxyReadResponse{}, err
	}
	revision := uint64(client.store.VerifiedRevision())
	if request.Epoch == epoch && request.Revision == revision {
		return service.ProxyReadResponse{Epoch: epoch, Revision: revision}, nil
	}
	view := client.store.ReadDiscoveryRecordPrefixes("", service.ProxyV2Prefix,
		routing.RecordKeyPrefixRoutes, routing.RecordKeyPrefixIPAMAssignments, routing.RecordKeyPrefixIPAMPools,
		ipsec.RecordKeyAddresses)
	if view == nil {
		return service.ProxyReadResponse{}, errors.New("Photon proxy directory has no committed state")
	}
	return service.ProxyReadResponse{
		Epoch: epoch, Revision: uint64(view.Revision), ManagedZone: view.ManagedZone, Network: view.Network,
	}, nil
}
