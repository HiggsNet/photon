package photonproxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
	photoncrypto "github.com/HiggsNet/photon/pkg/crypto"
	"github.com/HiggsNet/photon/pkg/service"
)

func directoryTestZone(t *testing.T) (*zone.NetworkState, zone.ZonePath, ed25519.PrivateKey) {
	t.Helper()
	network := zone.NewNetworkState()
	rootPublic, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerPublic, peerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := zone.RootZone
	peer := zone.ZonePath("test.")
	network.Zones[root] = zone.NewZoneState(root, &zone.ZoneAuthority{Zone: root, Epoch: 1, Threshold: 1, Keys: []zone.AuthorizedKey{{Key: rootPublic}}})
	authority := zone.ZoneAuthority{Zone: peer, Epoch: 1, Threshold: 1, Keys: []zone.AuthorizedKey{{
		Key: peerPublic, Capabilities: []zone.Capability{{Permissions: []zone.Permission{zone.PermWrite}}},
	}}}
	delegation := &zone.Delegation{ZoneName: peer, Authority: authority}
	if err := photoncrypto.SignDelegation(delegation, root, rootKey); err != nil {
		t.Fatal(err)
	}
	network.Zones[root].Delegations[peer] = delegation
	network.Zones[peer] = zone.NewZoneState(peer, &authority)
	return network, peer, peerKey
}

func TestDirectoryRefreshKeepsCachedRevisionAndExpiresLeaseLocally(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	now := time.Now()
	leaseUntil := now.Add(2 * time.Second).Truncate(time.Second)
	network, peer, peerKey := directoryTestZone(t)
	body, err := json.Marshal(service.ProxyV2Identity{
		ProxyV2Lease: service.ProxyV2Lease{Active: true, ExpiresAt: leaseUntil.Unix()},
		PublicKey:    delegationEncoding.EncodeToString(peerKey.Public().(ed25519.PublicKey)),
	})
	if err != nil {
		t.Fatal(err)
	}
	record := &zone.Record{Zone: peer, Key: service.ProxyV2IdentityKey, Type: service.ProxyV2IdentityType, Version: 1, Value: body}
	if err := photoncrypto.SignRecord(record, peerKey); err != nil {
		t.Fatal(err)
	}
	network.Zones[peer].Records[record.Key] = record
	socket := filepath.Join(t.TempDir(), "read.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan service.ProxyReadRequest, 10)
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var request service.ProxyReadRequest
			if json.NewDecoder(conn).Decode(&request) == nil {
				requests <- request
				reply := service.ProxyReadResponse{Epoch: "test-epoch", Revision: 7}
				if request.Epoch == "" {
					reply.ManagedZone, reply.Network = peer, network
				}
				_ = json.NewEncoder(conn).Encode(reply)
			}
			_ = conn.Close()
		}
	}()
	dir, err := openProxyDirectoryWithRefresh(ctx, socket, 250*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if first := <-requests; first.Kind != service.ProxyReadDirectory || first.Epoch != "" {
		t.Fatalf("initial request = %+v", first)
	}
	watch, release, ok := dir.watchV2(ctx, func(view service.ProxyDirectory, now time.Time) bool {
		identity := view.V2[peer].Identity
		return identity != nil && identity.ValidAt(now)
	})
	if !ok {
		t.Fatal("initial signed record was unavailable")
	}
	defer release()
	select {
	case next := <-requests:
		if next.Epoch != "test-epoch" || next.Revision != 7 {
			t.Fatalf("next request = %+v", next)
		}
	case <-time.After(time.Second):
		t.Fatal("no conditional refresh")
	}
	select {
	case <-watch.Done():
		if time.Now().Before(leaseUntil) || dir.snapshotV2().V2[peer].Identity != nil {
			t.Fatal("lease did not expire locally at its boundary")
		}
	case <-time.After(time.Until(leaseUntil) + time.Second):
		t.Fatal("expired lease retained the active session")
	}
}

func TestClientDirectoryReadsOnlyWhenNeeded(t *testing.T) {
	network, peer, _ := directoryTestZone(t)
	var revision, reads atomic.Uint64
	directory, err := openDirectory(t.Context(), func(_ context.Context, request service.ProxyReadRequest) (service.ProxyReadResponse, error) {
		reads.Add(1)
		reply := service.ProxyReadResponse{Epoch: "test-epoch", Revision: revision.Load()}
		if request.Epoch != reply.Epoch || request.Revision != reply.Revision {
			reply.ManagedZone, reply.Network = peer, network
		}
		return reply, nil
	}, 10*time.Millisecond, revision.Load)
	if err != nil {
		t.Fatal(err)
	}
	revision.Add(1)
	time.Sleep(50 * time.Millisecond)
	if got := reads.Load(); got != 1 {
		t.Fatalf("idle client read the directory %d times, want the startup read only", got)
	}
	for range 2 {
		view, err := directory.snapshotForClient(t.Context())
		if err != nil || view.ManagedZone != peer || !view.ValidUntil.After(time.Now()) {
			t.Fatalf("on-demand directory unavailable: %+v, %v", view, err)
		}
	}
	if got := reads.Load(); got != 2 {
		t.Fatalf("client read the directory %d times, want startup and one changed revision", got)
	}
}

func TestV2ClientLoadsPublishedIdentityBeforeReadyAndKeepsItOnRestart(t *testing.T) {
	network, peer, key := directoryTestZone(t)
	store := corestate.NewStore(&corestate.VerifiedState{ManagedZone: peer, Network: network, IdentityPrivateKey: key}, nil, nil)
	config := v2Config{
		StateDir: filepath.Join(t.TempDir(), "proxy"), DirectoryRefresh: time.Hour,
		Client: &v2ClientConfig{DefaultListen: "127.0.0.1:0"},
	}
	host := Host{
		ClientDirectoryRevision: func() uint64 { return uint64(store.VerifiedRevision()) },
		Read: func(_ context.Context, request service.ProxyReadRequest) (service.ProxyReadResponse, error) {
			view := store.ReadDiscoveryRecordPrefixes("", service.RecordKeyProxy)
			reply := service.ProxyReadResponse{Epoch: "test-epoch", Revision: uint64(view.Revision)}
			if request.Epoch != reply.Epoch || request.Revision != reply.Revision {
				reply.ManagedZone, reply.Network = view.ManagedZone, view.Network
			}
			return reply, nil
		},
		Publish: func(ctx context.Context, publication service.ProxyV2Publication) error {
			_, err := store.ApplyLocalIntent(ctx, corestate.ProxyV2Intent{Publication: publication}, time.Now())
			return err
		},
	}
	boot := func() (*service.ProxyV2Identity, uint64) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		ready := make(chan *service.ProxyV2Identity, 1)
		host.ClientReady = func(client *EmbeddedClient) {
			if client != nil {
				ready <- client.node.directory.snapshotV2().V2[peer].Identity
			}
		}
		done := make(chan error, 1)
		go func() { done <- runV2Node(ctx, config, host) }()
		var identity *service.ProxyV2Identity
		select {
		case identity = <-ready:
		case err := <-done:
			t.Fatalf("proxy exited before becoming ready: %v", err)
		case <-ctx.Done():
			t.Fatal("proxy did not become ready")
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if identity == nil || !identity.ValidAt(time.Now()) {
			t.Fatal("proxy became ready without its published signing identity")
		}
		record := store.ReadView().State.Network.Zones[peer].Records[service.ProxyV2IdentityKey]
		if record == nil {
			t.Fatal("client identity missing after shutdown")
		}
		_, lease, err := service.ParseProxyV2Record(service.ProxyV2Record{Key: record.Key, Type: record.Type, Value: record.Value})
		if err != nil || !lease.ValidAt(time.Now()) {
			t.Fatalf("client identity withdrawn at shutdown: %+v, %v", lease, err)
		}
		return identity, record.Version
	}
	first, firstVersion := boot()
	restarted, version := boot()
	if *first != *restarted || version != firstVersion {
		t.Fatalf("restart changed client identity or record version: %+v → %+v, %d → %d", first, restarted, firstVersion, version)
	}
}

func TestV2ShutdownWithdrawsEndpointsAndPreservesClient(t *testing.T) {
	network, peer, key := directoryTestZone(t)
	now := time.Now()
	value, err := json.Marshal(service.ProxyV2Identity{
		ProxyV2Lease: service.ProxyV2Lease{Active: true, ExpiresAt: now.Add(time.Hour).Unix()},
		PublicKey:    delegationEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
	})
	if err != nil {
		t.Fatal(err)
	}
	identity := service.ProxyV2Record{Key: service.ProxyV2IdentityKey, Type: service.ProxyV2IdentityType, Value: value}
	network.Zones[peer].Records[identity.Key] = &zone.Record{Zone: peer, Key: identity.Key, Type: identity.Type, Value: identity.Value}
	for _, legacy := range []bool{false, true} {
		var publications []service.ProxyV2Publication
		node := v2Node{
			ctx: t.Context(),
			config: v2Config{
				Client: &v2ClientConfig{}, Relay: &v2RelayConfig{}, Exits: map[string]v2ExitConfig{"wan": {}},
			},
			host: Host{
				Read: func(context.Context, service.ProxyReadRequest) (service.ProxyReadResponse, error) {
					return service.ProxyReadResponse{ManagedZone: peer, Network: network}, nil
				},
				Publish: func(_ context.Context, publication service.ProxyV2Publication) error {
					publications = append(publications, publication)
					if legacy && len(publication.Withdraw) != 0 {
						return errV2WithdrawalUnsupported
					}
					return nil
				},
			},
		}
		node.withdrawEndpoints()
		want := []string{service.ProxyV2EndpointPrefix + "relay", service.ProxyV2EndpointPrefix + "wan"}
		if len(publications) == 0 || !slices.Equal(publications[0].Withdraw, want) || publications[0].Replace {
			t.Fatalf("unexpected withdrawal: %+v", publications)
		}
		if !legacy && len(publications) != 1 {
			t.Fatalf("unexpected publications: %+v", publications)
		}
		if legacy {
			if len(publications) != 2 || !publications[1].Replace || len(publications[1].Records) != 1 {
				t.Fatalf("unexpected legacy withdrawal: %+v", publications)
			}
			kept := publications[1].Records[0]
			if kept.Key != identity.Key || kept.Type != identity.Type || string(kept.Value) != string(identity.Value) {
				t.Fatalf("legacy withdrawal changed identity: %+v", kept)
			}
		}
	}
}

func TestZoneTunnelPortUpdateAndRevocation(t *testing.T) {
	clientZone, serverZone := zone.ZonePath("client.example."), zone.ZonePath("exit.example.")
	serverConfig, clientTLS := testTLS(t)
	certPin := func(der []byte) string {
		t.Helper()
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return service.ProxyPublicKeyID(cert)
	}
	now := time.Now()
	proof := func(address, pin string) service.ProxyCapability {
		return service.ProxyCapability{Active: true, Address: address, Transport: service.ProxyTransport, SPKI: pin, ExpiresAt: now.Add(time.Hour)}
	}
	newView := func(path zone.ZonePath, value service.ProxyCapability) service.ProxyDirectory {
		return service.ProxyDirectory{ValidUntil: now.Add(time.Minute), Peers: map[zone.ZonePath]service.ProxyCapability{path: value}}
	}
	serverDirectory := &proxyDirectory{
		view: newView(clientZone, proof("", certPin(clientTLS.Certificates[0].Certificate[0]))), sessions: make(map[*watchedSession]struct{}),
	}
	access := &zoneAccess{directory: serverDirectory, allowed: []zone.ZonePath{clientZone}}
	serverConfig.VerifyConnection = access.verify
	old, staged := localTCP(t), localTCP(t)
	allowed := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	startTestServer(t, func(ctx context.Context) error {
		return serveTunnel(ctx, old, serverConfig, &tunnelHandler{allowed: allowed, access: access})
	})
	startTestServer(t, func(ctx context.Context) error {
		return serveTunnel(ctx, staged, serverConfig, &tunnelHandler{allowed: allowed, access: access})
	})

	target := localTCP(t)
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var buf [256]byte
				for {
					n, err := conn.Read(buf[:])
					if err != nil {
						return
					}
					if _, err := conn.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	serverPin := certPin(serverConfig.Certificates[0].Certificate[0])
	clientDirectory := &proxyDirectory{
		view: newView(serverZone, proof(old.Addr().String(), serverPin)), sessions: make(map[*watchedSession]struct{}),
	}
	client := &zoneTunnelClient{directory: clientDirectory, tls: clientTLS, zone: serverZone}
	t.Cleanup(client.closeIdleConnections)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	open := func() *tunnelStream {
		t.Helper()
		stream, err := client.open(ctx, target.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stream.Close() })
		return stream
	}
	echored := func(stream *tunnelStream, data string) {
		t.Helper()
		if _, err := io.WriteString(stream, data); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(data))
		if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != data {
			t.Fatalf("echo = %q, %v", buf, err)
		}
	}
	original := open()
	echored(original, "old port")
	updated := newView(serverZone, proof(staged.Addr().String(), serverPin))
	clientDirectory.update(&updated, time.Now())
	rotated := open()
	if client.address != staged.Addr().String() {
		t.Fatalf("new session used %v, expected staged port %v", client.address, staged.Addr())
	}
	echored(rotated, "new port")
	echored(original, "old session remains active")
	badPin := newView(serverZone, proof(staged.Addr().String(), strings.Repeat("20", 32)))
	wrong := &zoneTunnelClient{directory: &proxyDirectory{view: badPin, sessions: make(map[*watchedSession]struct{})}, tls: clientTLS, zone: serverZone}
	defer wrong.closeIdleConnections()
	if stream, err := wrong.open(ctx, target.Addr().String()); err == nil {
		_ = stream.Close()
		t.Fatal("trusted TLS CA bypassed the signed server public key")
	}
	withdrawn := service.ProxyDirectory{ValidUntil: now.Add(time.Minute)}
	serverDirectory.update(&withdrawn, time.Now())
	for _, stream := range []*tunnelStream{original, rotated} {
		if _, err := stream.Read(make([]byte, 1)); err == nil || ctx.Err() != nil {
			t.Fatalf("revoked session did not close promptly: %v", err)
		}
	}
	if stream, err := client.open(ctx, target.Addr().String()); err == nil {
		_ = stream.Close()
		t.Fatal("withdrawn client established a new session")
	}
}
