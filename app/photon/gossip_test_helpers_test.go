package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	photonlinux "github.com/HiggsNet/photon/internal/photonlinux"
	"github.com/HiggsNet/photon/pkg/core/gossip"
	corehost "github.com/HiggsNet/photon/pkg/core/host"
)

type testGossipDatagram struct {
	addr *net.UDPAddr
}

func (*testGossipDatagram) ReadDatagram([]byte) (int, *net.UDPAddr, error) {
	return 0, nil, net.ErrClosed
}
func (*testGossipDatagram) WriteDatagram(payload []byte, _ *net.UDPAddr) (int, error) {
	return len(payload), nil
}
func (datagram *testGossipDatagram) LocalAddr() *net.UDPAddr { return datagram.addr }
func (*testGossipDatagram) SetReadDeadline(time.Time) error  { return nil }
func (*testGossipDatagram) Close() error                     { return nil }

func setTestGossipTransport(t *testing.T, service *Daemon, transport *gossip.UDPTransport) {
	t.Helper()
	if err := service.gossipDriver.BindUDP(transport); err != nil {
		t.Fatal(err)
	}
}

func listenTestGossipTransport(listenAddr string, config gossip.UDPConfig) (*gossip.UDPTransport, error) {
	datagram, err := photonlinux.ListenGossipDatagram(listenAddr)
	if err != nil {
		return nil, err
	}
	transport, err := gossip.NewUDPTransport(config, datagram)
	if err != nil {
		_ = datagram.Close()
		return nil, err
	}
	return transport, nil
}

func receiveWithContext(ctx context.Context, transport *gossip.UDPTransport, deadline time.Time) (*gossip.Packet, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		readDeadline := deadline
		shortDeadline := time.Now().Add(250 * time.Millisecond)
		if shortDeadline.Before(readDeadline) {
			readDeadline = shortDeadline
		}
		packet, err := receiveWithDeadline(transport, readDeadline)
		if err == nil {
			return packet, nil
		}
		if time.Now().After(deadline) || !isReceiveTimeout(err) {
			return nil, err
		}
	}
}

func receiveWithDeadline(transport *gossip.UDPTransport, deadline time.Time) (*gossip.Packet, error) {
	if err := transport.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	for {
		packet, err := transport.Receive()
		if err == nil {
			return packet, nil
		}
		if errors.Is(err, gossip.ErrUnknownPeer) || errors.Is(err, gossip.ErrAddrMismatch) || errors.Is(err, gossip.ErrMessageTooLarge) {
			if !time.Now().Before(deadline) {
				return nil, os.ErrDeadlineExceeded
			}
			continue
		}
		return nil, err
	}
}

func isReceiveTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func TestGossipTestHelpersPreserveReceiveErrors(t *testing.T) {
	transport, err := gossip.NewUDPTransport(gossip.UDPConfig{PeerID: "local.catofes."}, &testGossipDatagram{})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	if _, err := receiveWithDeadline(transport, time.Now().Add(-time.Second)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("receive error = %v, want closed socket even after deadline", err)
	}
	if err := pumpEventLoopSync(t.Context(), nil, []*gossip.UDPTransport{transport}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("pump error = %v, want closed socket", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := pumpEventLoopSync(ctx, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("pump error = %v, want context cancellation", err)
	}
}

func pumpEventLoopSync(ctx context.Context, services []*Daemon, transports []*gossip.UDPTransport) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		processed := false
		for index, service := range services {
			var hostEvent corehost.Event
			select {
			case hostEvent = <-service.gossipDriver.Events():
			case hostEvent = <-service.gossipDriver.Completions():
			case hostEvent = <-service.gossipDriver.Continuations():
			default:
				continue
			}
			if _, err := service.handleGossipDriverEvent(ctx, hostEvent); err != nil {
				return fmt.Errorf("service %d event %T: %w", index, hostEvent, err)
			}
			processed = true
		}
		for index, transport := range transports {
			packet, err := receiveWithContext(ctx, transport, time.Now().Add(10*time.Millisecond))
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if isReceiveTimeout(err) {
					continue
				}
				return fmt.Errorf("transport %d receive: %w", index, err)
			}
			if _, err := services[index].handleGossipDriverEvent(ctx, corehost.GossipPacketReceived{Packet: packet}); err != nil {
				return fmt.Errorf("service %d packet: %w", index, err)
			}
			processed = true
		}
		if !processed {
			return nil
		}
	}
}
