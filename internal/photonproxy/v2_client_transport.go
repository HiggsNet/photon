package photonproxy

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/core/zone"

	"github.com/HiggsNet/photon/internal/trusttunnel"
	"github.com/HiggsNet/photon/pkg/service"
)

// V2ClientTransportConfig supplies local verified state and the network dialer
// for a client which reaches the first hop over public TCP.
type V2ClientTransportConfig struct {
	ReadDirectory     func(context.Context, service.ProxyReadRequest) (service.ProxyReadResponse, error)
	DirectoryRevision func() uint64
	// ReadKey returns a detached copy of the published proxy signing key.
	ReadKey     func() (ed25519.PrivateKey, error)
	DialContext func(context.Context, string, string) (net.Conn, error)
	LookupNetIP func(context.Context, string, string) ([]netip.Addr, error)
}

// V2ClientTransport uses the same verified directory, path and connection
// pool as the SOCKS5 client. It exposes streams directly to a Go caller.
type V2ClientTransport struct {
	ctx       context.Context
	cancel    context.CancelFunc
	directory *proxyDirectory
	pool      v2DialPool
	readKey   func() (ed25519.PrivateKey, error)
	mu        sync.RWMutex
}

func OpenV2ClientTransport(ctx context.Context, config V2ClientTransportConfig) (*V2ClientTransport, error) {
	if config.ReadDirectory == nil || config.DirectoryRevision == nil || config.ReadKey == nil || config.DialContext == nil {
		return nil, errors.New("Proxy v2 client transport requires a directory, signing key and public dialer")
	}
	lifetime, cancel := context.WithCancel(ctx)
	directory, err := openDirectory(lifetime, config.ReadDirectory, directoryRefresh, config.DirectoryRevision)
	if err != nil {
		cancel()
		return nil, err
	}
	return &V2ClientTransport{
		ctx: lifetime, cancel: cancel, directory: directory, readKey: config.ReadKey,
		pool: makeV2PublicDialPool(config.DialContext, config.LookupNetIP),
	}, nil
}

func makeV2PublicDialPool(dial func(context.Context, string, string) (net.Conn, error), lookup func(context.Context, string, string) ([]netip.Addr, error)) v2DialPool {
	return v2DialPool{
		dialPeer: func(ctx context.Context, _, _ string, address netip.AddrPort) (net.Conn, error) {
			return dial(ctx, "tcp", address.String())
		},
		lookupPeer: lookup,
	}
}

func (transport *V2ClientTransport) Close() {
	transport.cancel()
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.pool.close()
}

// Refresh applies changes from the local store, including revocations which
// invalidate already open streams. The read callback performs no network I/O.
func (transport *V2ClientTransport) Refresh(ctx context.Context) error {
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(transport.ctx, cancel)
	defer stop()
	return transport.directory.refreshNow(lifetime)
}

func (transport *V2ClientTransport) DialContext(ctx context.Context, route, target string) (net.Conn, error) {
	if _, err := splitTarget(target); err != nil {
		return nil, err
	}
	stream, closeStream, err := transport.open(ctx, route, target)
	if err != nil {
		return nil, err
	}
	return newV2StreamConn(stream, target, closeStream), nil
}

func (transport *V2ClientTransport) ListenPacket(ctx context.Context, route string) (net.PacketConn, error) {
	stream, closeStream, err := transport.open(ctx, route, trusttunnel.UDPAuthority)
	if err != nil {
		return nil, err
	}
	return newV2PacketConn(stream, closeStream), nil
}

func (transport *V2ClientTransport) open(ctx context.Context, route, target string) (*tunnelStream, func() error, error) {
	return transport.openWithPool(ctx, route, target, &transport.pool)
}

// ProbeConnectivity checks the same HTTPS endpoint as the desktop client.
// It uses a separate connection pool so a host can allow manual diagnostics
// on the underlay before it starts routing application traffic.
func (transport *V2ClientTransport) ProbeConnectivity(ctx context.Context, route string, dial func(context.Context, string, string) (net.Conn, error), lookup func(context.Context, string, string) ([]netip.Addr, error)) V2ProbeResult {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, v2QuickTimeout)
	defer cancel()
	pool := makeV2PublicDialPool(dial, lookup)
	defer pool.close()
	var result V2ProbeResult
	err := probeV2HTTPSOverDial(ctx, func(ctx context.Context, target string) (net.Conn, error) {
		stream, closeStream, err := transport.openWithPool(ctx, route, target, &pool)
		if err != nil {
			return nil, err
		}
		return newV2StreamConn(stream, target, closeStream), nil
	}, v2ConnectivityURL, http.StatusNoContent, 0, nil, &result)
	result.finish(ctx, start, err)
	return result
}

func (transport *V2ClientTransport) openWithPool(ctx context.Context, route, target string, pool *v2DialPool) (*tunnelStream, func() error, error) {
	transport.mu.RLock()
	defer transport.mu.RUnlock()
	if transport.ctx.Err() != nil {
		return nil, nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := ValidateV2PublicRoute(transport.directory.managedZone(), route); err != nil {
		return nil, nil, err
	}
	key, err := transport.readKey()
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	if len(key) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("Proxy v2 signing key is invalid")
	}

	// A dial context bounds setup. The stream remains usable after the caller
	// cancels that context and is closed with the connection or transport.
	lifetime, cancel := context.WithCancel(transport.ctx)
	setup, cancelSetup := context.WithTimeout(ctx, setupTimeout)
	defer cancelSetup()
	stop := context.AfterFunc(setup, cancel)
	client := v2Client{directory: transport.directory, pool: pool, key: key, route: route}
	stream, err := client.open(lifetime, target)
	detached := stop()
	if err != nil || !detached || setup.Err() != nil || lifetime.Err() != nil {
		cancel()
		if stream != nil {
			_ = stream.Close()
		}
		if setup.Err() != nil {
			return nil, nil, setup.Err()
		}
		if err == nil {
			err = net.ErrClosed
		}
		return nil, nil, err
	}
	return stream, sync.OnceValue(func() error {
		cancel()
		return stream.Close()
	}), nil
}

// V2PathDirectory lists relay and exit options from a verified directory.
type V2PathDirectory = v2EndpointDirectory

// PathDirectory reads available paths without opening any remote sockets.
func (transport *V2ClientTransport) PathDirectory(ctx context.Context) (V2PathDirectory, error) {
	view, err := transport.directory.snapshotForClient(ctx)
	if err != nil {
		return V2PathDirectory{}, err
	}
	return v2ListEndpoints(view, time.Now()), nil
}

// ValidateV2PublicRoute checks a v2 path that starts on the public underlay.
func ValidateV2PublicRoute(origin zone.ZonePath, route string) error {
	hops, err := v2Hops(route, origin)
	if err != nil {
		return err
	}
	if hops[0].Link != "h24" && hops[0].Link != "h26" {
		return errors.New("Proxy v2 first hop must use public h24 or h26")
	}
	return nil
}
