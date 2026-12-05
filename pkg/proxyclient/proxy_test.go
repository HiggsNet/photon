package proxyclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/HiggsNet/photon/internal/photonproxy"
	"github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
	"github.com/HiggsNet/photon/pkg/service"
)

func testLoopbackAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

func startTestProxyExit(t *testing.T, ctx context.Context, owner, device zone.ZonePath, store *state.Store, publicIP, port string) {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "exit.yaml")
	config := fmt.Sprintf(`state_dir: state
port_groups:
  wan:
    bind: [127.0.0.1]
    port: %s
exits:
  exit:
    bindings:
      - transport: trusttunnel+h2
        addresses:
          - host: %s
            via: [public-v4]
            port_set: wan
    accept_from: [%s]
    accept_to:
      - cidr: 127.0.0.1/32
        protocols: [tcp, udp]
`, port, publicIP, device)
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	exit, err := photonproxy.LoadEmbeddedConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = exit.Run(ctx, photonproxy.Host{
			Read: func(ctx context.Context, request service.ProxyReadRequest) (service.ProxyReadResponse, error) {
				reply := service.ProxyReadResponse{Epoch: "test", Revision: uint64(store.VerifiedRevision())}
				if request.Kind == service.ProxyReadDirectory && (request.Epoch != reply.Epoch || request.Revision != reply.Revision) {
					view := store.ReadDiscoveryRecordPrefixes("", service.ProxyV2Prefix)
					reply.ManagedZone, reply.Network, reply.Revision = view.ManagedZone, view.Network, uint64(view.Revision)
				}
				return reply, ctx.Err()
			},
			Publish: func(ctx context.Context, publication service.ProxyV2Publication) error {
				_, err := store.ApplyLocalIntent(ctx, state.ProxyV2Intent{Publication: publication}, time.Now())
				return err
			},
			DialDirect: func(context.Context, service.ProxyDirectLink, uint16) (net.Conn, error) {
				return nil, errors.New("fixture serves public TCP only")
			},
			ListenDirect: func(context.Context, uint16) (net.Listener, error) {
				return nil, errors.New("fixture serves public TCP only")
			},
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			t.Errorf("test exit: %v", runErr)
		}
	})
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		snapshot, _, err := store.ReadZoneSnapshot(owner, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if snapshot.Records[service.ProxyV2EndpointPrefix+"exit"] != nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-done:
			t.Fatalf("test exit failed to publish: %v", runErr)
		case <-ticker.C:
		}
	}
}

func checkProxyTCP(t *testing.T, ctx context.Context, client *Client, route string) {
	t.Helper()
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		conn, err := target.Accept()
		if err == nil {
			defer conn.Close()
			payload, err := io.ReadAll(conn)
			if err == nil {
				_, _ = conn.Write(payload)
			}
		}
	}()
	setup, cancel := context.WithCancel(ctx)
	conn, err := client.DialContext(setup, route, target.Addr().String())
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("TCP read deadline: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("photon-tcp"), 1024)
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("TCP echo after half-close: got %d bytes, want %d: %v", len(got), len(payload), err)
	}
}

func checkProxyUDP(t *testing.T, ctx context.Context, client *Client, route string) {
	t.Helper()
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		buffer := make([]byte, 65535)
		n, source, err := target.ReadFromUDP(buffer)
		if err == nil {
			_, _ = target.WriteToUDP(buffer[:n], source)
		}
	}()
	setup, cancel := context.WithCancel(ctx)
	packet, err := client.ListenPacket(setup, route)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	if err := packet.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := packet.ReadFrom(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("UDP read deadline: %v", err)
	}
	if err := packet.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("photon-udp"), 1024)
	if n, err := packet.WriteTo(payload, target.LocalAddr()); err != nil || n != len(payload) {
		t.Fatalf("UDP write: %d, %v", n, err)
	}
	buffer := make([]byte, len(payload))
	n, from, err := packet.ReadFrom(buffer)
	if err != nil || from.String() != target.LocalAddr().String() || !bytes.Equal(buffer[:n], payload) {
		t.Fatalf("UDP echo: got %d bytes from %v, want %d from %s: %v", n, from, len(payload), target.LocalAddr(), err)
	}
}
