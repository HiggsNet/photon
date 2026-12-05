// Package proxyclient hosts the client lifecycle for embedding Photon.
package proxyclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/HiggsNet/photon/internal/photonproxy"
	"github.com/HiggsNet/photon/pkg/core/gossip"
	"github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
)

// ErrClosed indicates that the client has stopped.
var ErrClosed = errors.New("Photon proxy client is closed")

// Bootstrap describes a public Gossip peer and its host:port address.
type Bootstrap struct {
	Peer    zone.ZonePath
	Address string
}

// Config supplies the device identity and ordered public Gossip bootstraps. The
// network callbacks let a VPN host protect TCP, UDP and resolver sockets.
// With no callbacks, the client uses the system network.
type Config struct {
	StatePath            string
	Zone                 zone.ZonePath
	TrustedRootPublicKey ed25519.PublicKey
	Bootstraps           []Bootstrap

	DialContext  func(context.Context, string, string) (net.Conn, error)
	ListenPacket func(context.Context, string, string) (net.PacketConn, error)
	LookupNetIP  func(context.Context, string, string) ([]netip.Addr, error)

	// Optional overrides for hosts that permit Gossip before proxy traffic.
	ProxyDialContext func(context.Context, string, string) (net.Conn, error)
	ProxyLookupNetIP func(context.Context, string, string) ([]netip.Addr, error)
}

// Client owns the persistent device state. Gossip networking is started only
// for an explicitly requested round.
type Client struct {
	config       Config
	bootstraps   []bootstrapTarget
	bootstrapIDs []string
	db           *state.BoltStore
	store        *state.Store
	proxy        *photonproxy.V2ClientTransport

	ctx       context.Context
	cancel    context.CancelFunc
	active    chan struct{}
	closeOnce sync.Once
	closeErr  error
}

// Open opens or creates the device state. Network I/O starts with Sync.
func Open(ctx context.Context, config Config) (*Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !config.Zone.Valid() || config.Zone.IsRoot() || len(config.TrustedRootPublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("Photon proxy client requires a non-root device Zone and a trusted root public key")
	}
	bootstraps, bootstrapIDs, err := prepareBootstraps(config.Zone, config.Bootstraps)
	if err != nil {
		return nil, err
	}
	config.TrustedRootPublicKey = bytes.Clone(config.TrustedRootPublicKey)
	config.Bootstraps = slices.Clone(config.Bootstraps)
	if config.DialContext == nil {
		config.DialContext = (&net.Dialer{}).DialContext
	}
	if config.ListenPacket == nil {
		config.ListenPacket = (&net.ListenConfig{}).ListenPacket
	}
	if config.LookupNetIP == nil {
		config.LookupNetIP = net.DefaultResolver.LookupNetIP
	}
	if config.ProxyDialContext == nil {
		config.ProxyDialContext = config.DialContext
	}
	if config.ProxyLookupNetIP == nil {
		config.ProxyLookupNetIP = config.LookupNetIP
	}
	db, store, err := openState(ctx, config)
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(context.Background())
	client := &Client{
		config: config, bootstraps: bootstraps, bootstrapIDs: bootstrapIDs, db: db, store: store,
		ctx: lifetime, cancel: cancel, active: make(chan struct{}, 1),
	}
	client.proxy, err = photonproxy.OpenV2ClientTransport(lifetime, photonproxy.V2ClientTransportConfig{
		ReadDirectory: client.readProxyDirectory,
		DirectoryRevision: func() uint64 {
			return uint64(store.VerifiedRevision())
		},
		ReadKey: client.readProxyKey, DialContext: config.ProxyDialContext, LookupNetIP: config.ProxyLookupNetIP,
	})
	if err != nil {
		cancel()
		store.Close()
		return nil, errors.Join(err, db.Close())
	}
	return client, nil
}

// JoinRequest returns the public device identity for the parent Zone to
// authorize. Its key survives application restarts.
func (client *Client) JoinRequest() (*gossip.JoinRequest, error) {
	if client.ctx.Err() != nil {
		return nil, ErrClosed
	}
	view := client.store.ReadView()
	key := view.State.IdentityPrivateKey
	defer clear(key)
	return gossip.NewJoinRequest(client.config.Zone, key.Public().(ed25519.PublicKey))
}

// AdmissionStatus reads the last committed authorization state without opening
// any sockets.
func (client *Client) AdmissionStatus() (gossip.AdmissionDiagnosis, error) {
	if client.ctx.Err() != nil {
		return gossip.AdmissionDiagnosis{}, ErrClosed
	}
	view := client.store.ReadView()
	defer clear(view.State.IdentityPrivateKey)
	return gossip.DiagnoseAutoJoinAdmission(view.State, view.Gossip, client.bootstrapIDs, time.Now()), nil
}

type bootstrapTarget struct {
	peer zone.ZonePath
	host string
	port uint16
}

func prepareBootstraps(local zone.ZonePath, entries []Bootstrap) ([]bootstrapTarget, []string, error) {
	if len(entries) == 0 {
		return nil, nil, errors.New("Photon proxy client requires at least one Gossip bootstrap")
	}
	targets := make([]bootstrapTarget, 0, len(entries))
	peerIDs := make([]string, 0, len(entries))
	seenPeer := make(map[zone.ZonePath]bool, len(entries))
	seenTarget := make(map[bootstrapTarget]bool, len(entries))
	for _, entry := range entries {
		if !entry.Peer.Valid() || entry.Peer == local {
			return nil, nil, fmt.Errorf("invalid Photon bootstrap Zone %q", entry.Peer)
		}
		host, portText, err := net.SplitHostPort(entry.Address)
		if err != nil {
			return nil, nil, fmt.Errorf("parse Photon bootstrap %s: %w", entry.Peer, err)
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 || host == "" {
			return nil, nil, fmt.Errorf("Photon bootstrap %s requires a host and nonzero port", entry.Peer)
		}
		target := bootstrapTarget{peer: entry.Peer, host: host, port: uint16(port)}
		if !seenTarget[target] {
			targets = append(targets, target)
			seenTarget[target] = true
		}
		if !seenPeer[entry.Peer] {
			peerIDs = append(peerIDs, entry.Peer.String())
			seenPeer[entry.Peer] = true
		}
	}
	return targets, peerIDs, nil
}

// Close stops the active round and proxy transports while retaining the
// published client identity and its lease in persistent state.
func (client *Client) Close() error {
	client.closeOnce.Do(func() {
		client.cancel()
		client.active <- struct{}{}
		defer func() { <-client.active }()
		client.proxy.Close()
		client.store.Close()
		client.closeErr = client.db.Close()
	})
	return client.closeErr
}

func openState(ctx context.Context, config Config) (db *state.BoltStore, store *state.Store, err error) {
	file, err := os.Lstat(config.StatePath)
	if err == nil {
		if !file.Mode().IsRegular() || file.Size() == 0 {
			return nil, nil, errors.New("existing Photon proxy client state must be a nonempty regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	db, err = state.OpenBoltStore(config.StatePath, 0600, time.Second)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, db.Close())
		}
	}()
	candidate, revision, _, found, err := db.LoadCommon()
	if err != nil {
		return db, nil, err
	}
	if !found {
		_, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			return db, nil, err
		}
		defer clear(key)
		candidate, err = state.NewPendingIdentity(config.Zone, config.TrustedRootPublicKey, key)
		if err != nil {
			return db, nil, err
		}
	}
	defer clear(candidate.Verified.IdentityPrivateKey)
	if candidate.Verified.ManagedZone != config.Zone || !bytes.Equal(candidate.Verified.TrustedRootPublicKey, config.TrustedRootPublicKey) {
		return db, nil, errors.New("Photon proxy client state belongs to a different Zone or trust root")
	}
	if len(candidate.Verified.IdentityPrivateKey) != ed25519.PrivateKeySize {
		return db, nil, errors.New("Photon proxy client state lacks the device Zone key")
	}
	if !found {
		err = db.CommitCommon(ctx, candidate, state.ChangeSet{NetworkChanged: true, SecurityPriority: true})
		if err != nil {
			return db, nil, err
		}
	}
	store, err = state.RestoreStore(candidate, revision, db.CommitCommon, db.CommitCheckpoints)
	return db, store, err
}
