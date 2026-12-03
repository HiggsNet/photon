package host

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

var (
	ErrDatagramReceiverRequired = errors.New("gossip datagram receiver is required")
	ErrDatagramReceiverStarted  = errors.New("gossip datagram receiver is already started")
	ErrUDPTransportRequired     = errors.New("gossip UDP transport is required")
)

// bindUDPLocked permits replacing an unstarted socket and keeps the old
// socket's UDP state separate from the new socket and the shared TCP peers.
func (transport *Transport) bindUDPLocked(udp *gossip.UDPTransport) error {
	if transport.stopped {
		return ErrGossipDriverStopped
	}
	if transport.udp == udp {
		return nil
	}
	if transport.receiver != nil {
		return ErrDatagramReceiverStarted
	}
	if transport.udp != nil {
		transport.udp.BindPeerTable(nil)
		transport.peers.clearUDP()
	}
	udp.BindPeerTable(&transport.peers)
	transport.udp = udp
	return nil
}

// BindUDP installs an unstarted UDP implementation.
func (driver *GossipDriver) BindUDP(udp *gossip.UDPTransport) error {
	if driver == nil {
		return ErrGossipDriverStopped
	}
	if udp == nil {
		return ErrUDPTransportRequired
	}
	driver.transport.mu.Lock()
	defer driver.transport.mu.Unlock()
	return driver.transport.bindUDPLocked(udp)
}

// StartUDP starts reading UDP packets into the host event queue.
func (driver *GossipDriver) StartUDP(ctx context.Context, udp *gossip.UDPTransport, onError func(error)) error {
	if udp == nil {
		return ErrUDPTransportRequired
	}
	return driver.startDatagramReceiver(ctx, udp, onError)
}

func (driver *GossipDriver) Transport() *Transport {
	if driver == nil {
		return nil
	}
	return &driver.transport
}

func (driver *GossipDriver) startDatagramReceiver(ctx context.Context, receiver datagramReceiver, onError func(error)) error {
	if driver == nil {
		return ErrGossipDriverStopped
	}
	return driver.transport.startUDP(ctx, receiver, func(packet *gossip.Packet) {
		select {
		case driver.events <- GossipPacketReceived{Packet: packet}:
		default:
			driver.recordGossipDatagramDrop(packet)
		}
	}, onError)
}

// datagramReceiver is the receive/close capability owned by GossipDriver.
// Protocol decoding and peer validation may still live in the adapter; the
// common driver owns the single blocking receive goroutine, event-queue
// backpressure and shutdown ordering.
type datagramReceiver interface {
	Receive() (*gossip.Packet, error)
	Close() error
}

func (transport *Transport) startUDP(
	ctx context.Context,
	receiver datagramReceiver,
	onPacket func(*gossip.Packet),
	onError func(error),
) error {
	if receiver == nil {
		return ErrDatagramReceiverRequired
	}
	if ctx == nil {
		ctx = context.Background()
	}
	receiveCtx, cancel := context.WithCancel(ctx)
	transport.mu.Lock()
	if transport.stopped {
		transport.mu.Unlock()
		cancel()
		return ErrGossipDriverStopped
	}
	if transport.receiver != nil {
		transport.mu.Unlock()
		cancel()
		return ErrDatagramReceiverStarted
	}
	if udp, ok := receiver.(*gossip.UDPTransport); ok {
		if err := transport.bindUDPLocked(udp); err != nil {
			transport.mu.Unlock()
			cancel()
			return err
		}
	}
	transport.receiver = receiver
	transport.cancelUDP = cancel
	transport.udpWorkers.Add(1)
	transport.mu.Unlock()

	go transport.receiveUDP(receiveCtx, receiver, onPacket, onError)
	return nil
}

func (transport *Transport) receiveUDP(
	ctx context.Context,
	receiver datagramReceiver,
	onPacket func(*gossip.Packet),
	onError func(error),
) {
	defer transport.udpWorkers.Done()
	var closeOnce sync.Once
	closeReceiver := func() { closeOnce.Do(func() { _ = receiver.Close() }) }
	stopClose := context.AfterFunc(ctx, closeReceiver)
	defer stopClose()
	defer closeReceiver()

	for {
		packet, err := receiver.Receive()
		if err != nil {
			if isRoutineDatagramReceiveError(err) {
				select {
				case <-ctx.Done():
					return
				default:
					continue
				}
			}
			if onError != nil {
				onError(err)
			}
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		default:
		}
		onPacket(packet)
	}
}

func isRoutineDatagramReceiveError(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
