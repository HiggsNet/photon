package proxyclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	"github.com/HiggsNet/photon/pkg/core/host"
	"github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
	photoncrypto "github.com/HiggsNet/photon/pkg/crypto"
	"github.com/HiggsNet/photon/pkg/service"
)

func TestGossipSyncColdCatalogBeyondTCPQuotaBurst(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	rootPublic, rootKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const device, bootstrap = zone.ZonePath("phone."), zone.ZonePath("bootstrap.")
	packet, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	listener, err := net.Listen("tcp4", packet.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := Open(ctx, Config{
		StatePath: filepath.Join(t.TempDir(), "state.db"), Zone: device, TrustedRootPublicKey: rootPublic,
		Bootstraps: []Bootstrap{{Peer: bootstrap, Address: listener.Addr().String()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	join, err := client.JoinRequest()
	if err != nil {
		t.Fatal(err)
	}

	network := zone.NewNetworkState()
	root := zone.NewZoneState(zone.RootZone, photoncrypto.ConfiguredRootAuthority(rootPublic))
	network.Zones[zone.RootZone] = root
	paths := []zone.ZonePath{bootstrap, device}
	for i := range 24 {
		paths = append(paths, zone.ZonePath(fmt.Sprintf("node-%02d.", i)))
	}
	for _, path := range paths {
		public := rootPublic
		if path == device {
			public = join.PublicKey
		}
		delegation := &zone.Delegation{
			ZoneName: path, Scope: zone.DelegationScopeDirectChild,
			Authority: zone.ZoneAuthority{Zone: path, Epoch: 1, Threshold: 1, Keys: []zone.AuthorizedKey{{
				Key: public, Capabilities: []zone.Capability{{Permissions: []zone.Permission{zone.PermWrite}}},
			}}},
		}
		if err := photoncrypto.SignDelegation(delegation, zone.RootZone, rootKey); err != nil {
			t.Fatal(err)
		}
		root.Delegations[path] = delegation
		network.Zones[path] = zone.NewZoneState(path, &delegation.Authority)
	}
	network.ConfigureRecordValidation(photoncrypto.VerifyRecord, photoncrypto.RecordHash)
	serverStore := state.NewStore(&state.VerifiedState{
		ManagedZone: bootstrap, Network: network, TrustedRootPublicKey: rootPublic, IdentityPrivateKey: rootKey,
	}, nil, nil)
	t.Cleanup(serverStore.Close)
	startTestBootstrap(t, ctx, bootstrap, serverStore, packet, listener)

	result, err := client.Sync(ctx)
	if err != nil {
		var quotaErr *gossip.QuotaExceededError
		if errors.As(err, &quotaErr) {
			t.Logf("local quota: requested bytes=%d objects=%d, available bytes=%d objects=%d",
				quotaErr.RequestedBytes, quotaErr.RequestedObjects, quotaErr.AvailableBytes, quotaErr.AvailableObjects)
		}
		t.Fatalf("cold Sync: %v", err)
	}
	if !result.Changed || result.Bootstrap != bootstrap || result.Admission.Pending {
		t.Fatalf("cold Sync = %+v", result)
	}
	view := client.store.ReadView()
	for _, path := range paths {
		if view.State.Network.Zones[path] == nil {
			t.Errorf("cold Sync did not commit %s", path)
		}
	}
}

func TestGossipAutoJoinAndPushIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	rootPublic, rootKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const device, bootstrap = zone.ZonePath("phone."), zone.ZonePath("bootstrap.")
	packet, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	listener, err := net.Listen("tcp4", packet.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	exitAddress := testLoopbackAddress(t)
	const publicExitIP = "1.1.1.1"
	_, exitPort, err := net.SplitHostPort(exitAddress)
	if err != nil {
		t.Fatal(err)
	}
	publicExit := net.JoinHostPort(publicExitIP, exitPort)
	config := Config{
		StatePath: filepath.Join(t.TempDir(), "state.db"), Zone: device,
		TrustedRootPublicKey: rootPublic,
		Bootstraps: []Bootstrap{
			{Peer: "offline.", Address: "unreachable.invalid:1080"},
			{Peer: bootstrap, Address: listener.Addr().String()},
		},
	}
	var failedLookups int
	config.LookupNetIP = func(_ context.Context, _, hostname string) ([]netip.Addr, error) {
		if hostname == "unreachable.invalid" {
			failedLookups++
		}
		return nil, &net.DNSError{Name: hostname, IsNotFound: true}
	}
	config.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil || host != "127.0.0.1" {
			return nil, errors.New("test dial is limited to IPv4 loopback")
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	config.ProxyDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != publicExit {
			return nil, errors.New("test proxy dial is limited to the discovered exit")
		}
		return (&net.Dialer{}).DialContext(ctx, network, exitAddress)
	}
	var clientPacket net.PacketConn
	listen := net.ListenConfig{}
	config.ListenPacket = func(ctx context.Context, network, address string) (net.PacketConn, error) {
		conn, err := listen.ListenPacket(ctx, network, address)
		clientPacket = conn
		return conn, err
	}
	client, err := Open(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	request, err := client.JoinRequest()
	if err != nil {
		t.Fatal(err)
	}
	admission, err := client.AdmissionStatus()
	if err != nil || !admission.Pending || clientPacket != nil {
		t.Fatalf("open did not leave the device offline and pending: %+v, %v", admission, err)
	}
	if err := client.PushIdentity(ctx); !errors.Is(err, ErrAdmissionPending) {
		t.Fatalf("PushIdentity before admission = %v", err)
	}
	bootstrapPublic, bootstrapKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	network := zone.NewNetworkState()
	root := zone.NewZoneState(zone.RootZone, photoncrypto.ConfiguredRootAuthority(rootPublic))
	network.Zones[zone.RootZone] = root
	for path, public := range map[zone.ZonePath]ed25519.PublicKey{bootstrap: bootstrapPublic, device: request.PublicKey} {
		scope := ""
		if path == device {
			scope = service.ProxyV2IdentityKey
		}
		delegation := &zone.Delegation{
			ZoneName: path, Scope: zone.DelegationScopeDirectChild,
			Authority: zone.ZoneAuthority{Zone: path, Epoch: 1, Threshold: 1, Keys: []zone.AuthorizedKey{{
				Key: public, Capabilities: []zone.Capability{{Permissions: []zone.Permission{zone.PermWrite}, KeyPrefix: scope}},
			}}},
		}
		if err := photoncrypto.SignDelegation(delegation, zone.RootZone, rootKey); err != nil {
			t.Fatal(err)
		}
		root.Delegations[path] = delegation
	}
	network.Zones[bootstrap] = zone.NewZoneState(bootstrap, &root.Delegations[bootstrap].Authority)
	network.ConfigureRecordValidation(photoncrypto.VerifyRecord, photoncrypto.RecordHash)
	serverStore := state.NewStore(&state.VerifiedState{
		ManagedZone: bootstrap, Network: network, TrustedRootPublicKey: rootPublic, IdentityPrivateKey: bootstrapKey,
	}, nil, nil)
	t.Cleanup(serverStore.Close)
	if _, err := serverStore.ApplyLocalIntent(ctx, state.PutRecordIntent{
		Zone: bootstrap, Key: "test/record", Type: "policy.string", Value: []byte("bootstrap"),
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	server := startTestBootstrap(t, ctx, bootstrap, serverStore, packet, listener)

	result, err := client.Sync(ctx)
	if err != nil || !result.Changed || result.Admission.Pending || result.Bootstrap != bootstrap || failedLookups != 1 {
		t.Fatalf("auto-join sync = %+v, %v", result, err)
	}
	if _, err := clientPacket.WriteTo([]byte{0}, packet.LocalAddr()); err == nil {
		t.Fatal("UDP socket was left open after Sync")
	}
	if record, err := client.localIdentity(time.Now()); err != nil || record != nil {
		t.Fatalf("Sync published an identity before initial Push: %v", err)
	}
	if err := client.PushIdentity(ctx); err != nil {
		t.Fatalf("PushIdentity = %v", err)
	}
	if failedLookups != 2 {
		t.Fatalf("PushIdentity did not try the first bootstrap: %d lookups", failedLookups)
	}
	publishedRevision := client.store.VerifiedRevision()
	checkpoint := server.Observability.Snapshots(time.Now())[device.String()]
	if checkpoint.ObjectPullStats == nil || checkpoint.ObjectPullStats.LastTransport != "tcp-long-inbound" {
		t.Fatalf("bootstrap did not pull over the device's outbound TCP session: %+v", checkpoint.ObjectPullStats)
	}
	deviceSnapshot, revoked, err := serverStore.ReadZoneSnapshot(device, time.Now())
	if err != nil || revoked || deviceSnapshot == nil || deviceSnapshot.Records[service.ProxyV2IdentityKey] == nil {
		t.Fatalf("bootstrap did not commit the device identity: %v", err)
	}
	record := deviceSnapshot.Records[service.ProxyV2IdentityKey]
	var identity service.ProxyV2Identity
	if err := json.Unmarshal(record.Value, &identity); err != nil || !identity.ValidAt(time.Now()) ||
		identity.PublicKey == base64.RawURLEncoding.EncodeToString(request.PublicKey) {
		t.Fatalf("invalid proxy identity: %+v, %v", identity, err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	checkRetainedIdentity(t, serverStore, record)
	restored, err := Open(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	restoredRequest, err := restored.JoinRequest()
	if err != nil || !bytes.Equal(restoredRequest.PublicKey, request.PublicKey) {
		t.Fatalf("reopen changed the device key: %v", err)
	}
	checkRetainedIdentity(t, restored.store, record)
	snapshot, revoked, err := restored.store.ReadZoneSnapshot(bootstrap, time.Now())
	if err != nil || revoked || snapshot == nil || snapshot.Records["test/record"] == nil ||
		string(snapshot.Records["test/record"].Value) != "bootstrap" || restored.store.VerifiedRevision() != publishedRevision {
		t.Fatalf("reopen lost the verified snapshot or revision: %v", err)
	}
	startTestProxyExit(t, ctx, bootstrap, device, serverStore, publicExitIP, exitPort)
	if _, err := restored.Sync(ctx); err != nil {
		t.Fatalf("sync published exit: %v", err)
	}
	route := bootstrap.String() + "@h24"
	checkProxyTCP(t, ctx, restored, route)
	checkProxyUDP(t, ctx, restored, route)
	// A manual probe uses the underlay callback, independent of the proxy
	// dialer which may be reserved for VPN traffic.
	probe := restored.ProbeConnectivity(ctx, route)
	if probe.OK || probe.FailedHop == nil || *probe.FailedHop != 0 ||
		!strings.Contains(probe.Error, "test dial is limited to IPv4 loopback") {
		t.Fatalf("underlay connectivity probe = %+v", probe)
	}
	revision := restored.store.VerifiedRevision()
	if err := restored.PushIdentity(ctx); err != nil || restored.store.VerifiedRevision() != revision {
		t.Fatalf("retry changed a still-valid proxy identity: %v", err)
	}
	checkRetainedIdentity(t, serverStore, record)

	// A normal Sync renews a lease that is nearing expiration in place.
	shortenIdentityLease(t, ctx, restored, identity)
	if _, err := restored.Sync(ctx); err != nil {
		t.Fatalf("automatic identity renewal: %v", err)
	}
	renewed, err := restored.localIdentity(time.Now())
	var renewal service.ProxyV2Identity
	if err != nil || renewed == nil || json.Unmarshal(renewed.Value, &renewal) != nil ||
		renewal.PublicKey != identity.PublicKey || renewal.ExpiresAt < time.Now().Add(47*time.Hour).Unix() {
		t.Fatalf("Sync did not renew the original key for 48 hours: %+v, %v", renewal, err)
	}
	checkRetainedIdentity(t, serverStore, renewed)

	// Simulate losing the network after the replacement is signed locally.
	// Reopening must send the same record rather than create another one.
	shortenIdentityLease(t, ctx, restored, identity)
	key, err := restored.readProxyKey()
	if err != nil {
		t.Fatal(err)
	}
	unconfirmed, err := restored.stageIdentity(ctx, key, time.Now())
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	checkRetainedIdentity(t, serverStore, renewed)
	if err := restored.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.Sync(ctx); err != nil {
		t.Fatalf("confirm renewal after restart: %v", err)
	}
	checkRetainedIdentity(t, reopened.store, unconfirmed)
	checkRetainedIdentity(t, serverStore, unconfirmed)

	if _, err := reopened.store.ApplyLocalIntent(ctx, state.ProxyV2Intent{
		Publication: service.ProxyV2Publication{Withdraw: []string{service.ProxyV2IdentityKey}},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	withdrawn, err := reopened.localIdentity(time.Now())
	var inactive service.ProxyV2Identity
	if err != nil || withdrawn == nil || json.Unmarshal(withdrawn.Value, &inactive) != nil || inactive.Active {
		t.Fatalf("explicit withdrawal fixture: %+v, %v", inactive, err)
	}
	if _, err := reopened.Sync(ctx); err != nil {
		t.Fatalf("sync after explicit withdrawal: %v", err)
	}
	checkRetainedIdentity(t, reopened.store, withdrawn)
}

func shortenIdentityLease(t *testing.T, ctx context.Context, client *Client, identity service.ProxyV2Identity) {
	t.Helper()
	now := time.Now()
	identity.ExpiresAt = now.Add(30 * time.Minute).Unix()
	raw, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.store.ApplyLocalIntent(ctx, state.ProxyV2Intent{
		Publication: service.ProxyV2Publication{Records: []service.ProxyV2Record{{
			Key: service.ProxyV2IdentityKey, Type: service.ProxyV2IdentityType, Value: raw,
		}}},
	}, now)
	if err != nil || !result.Committed {
		t.Fatalf("set short fixture lease: committed=%t, err=%v", result.Committed, err)
	}
}

func checkRetainedIdentity(t *testing.T, store *state.Store, original *zone.Record) {
	t.Helper()
	snapshot, revoked, err := store.ReadZoneSnapshot(original.Zone, time.Now())
	if err != nil || revoked || snapshot == nil {
		t.Fatalf("read retained client identity: revoked=%t, err=%v", revoked, err)
	}
	record := snapshot.Records[service.ProxyV2IdentityKey]
	if record == nil || !bytes.Equal(photoncrypto.RecordHash(record), photoncrypto.RecordHash(original)) {
		t.Fatal("client identity or its lease changed")
	}
}

func startTestBootstrap(t *testing.T, ctx context.Context, bootstrap zone.ZonePath, store *state.Store, packet *net.UDPConn, listener net.Listener) *host.GossipDriver {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	driver := host.NewGossipDriver(nil, 0, store, host.GossipDriverConfig{PeerID: bootstrap.String()})
	t.Cleanup(driver.Stop)
	t.Cleanup(cancel)
	transport, err := gossip.NewUDPTransport(gossip.UDPConfig{PeerID: bootstrap.String()}, udpDatagram{
		PacketConn: packet, local: packet.LocalAddr().(*net.UDPAddr),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := driver.StartTCP(ctx, host.TCPConfig{
		Listener: listener,
		Dial: func(ctx context.Context, endpoint string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", endpoint)
		},
		Short: host.TCPClientConfig{Client: host.ShortTCPClient{}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := driver.BindUDP(transport); err != nil {
		t.Fatal(err)
	}
	if err := driver.RefreshGossipDiscovery(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := driver.StartUDP(ctx, transport, nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for {
			var event host.Event
			select {
			case <-ctx.Done():
				done <- nil
				return
			case event = <-driver.Events():
			case event = <-driver.Completions():
			case event = <-driver.Continuations():
			}
			if _, err := driver.HandleGossipHostEvent(ctx, event, time.Now()); err != nil && ctx.Err() == nil {
				done <- err
				return
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("bootstrap event loop: %v", err)
		}
	})
	return driver
}

func TestOpenPreservesUninitializedExistingState(t *testing.T) {
	file := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	root, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := Open(t.Context(), Config{
		StatePath: file, Zone: "phone.", TrustedRootPublicKey: root,
		Bootstraps: []Bootstrap{{Peer: "bootstrap.", Address: "127.0.0.1:1080"}},
	})
	if err == nil {
		client.Close()
		t.Fatal("Open initialized a preexisting empty state file")
	}
	info, err := os.Stat(file)
	if err != nil || info.Size() != 0 {
		t.Fatalf("Open modified preexisting state: %v", err)
	}
}
