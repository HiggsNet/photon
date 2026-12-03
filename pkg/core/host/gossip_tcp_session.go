package host

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

const tcpObjectPullQueue = 4

type tcpObjectPullWrite struct {
	frame   gossip.ObjectPullFrame
	respond bool
}

type tcpObjectPullSession struct {
	conn      *tls.Conn
	peer      string
	protocol  string
	connected time.Time
	sent      chan tcpObjectPullWrite
	done      chan struct{}
	closeOnce sync.Once

	mu      sync.Mutex
	nextID  uint64
	pending map[uint64]chan *gossip.ObjectPullResponse
	err     error
}

func newTCPObjectPullSession(conn *tls.Conn, peer string) *tcpObjectPullSession {
	return &tcpObjectPullSession{
		conn: conn, peer: peer, protocol: conn.ConnectionState().NegotiatedProtocol, connected: time.Now(),
		sent: make(chan tcpObjectPullWrite, tcpObjectPullQueue), done: make(chan struct{}),
		pending: make(map[uint64]chan *gossip.ObjectPullResponse),
	}
}

func (s *tcpObjectPullSession) close(err error) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.err = err
		close(s.done)
		s.mu.Unlock()
		_ = s.conn.NetConn().Close()
	})
}

func (s *tcpObjectPullSession) failure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *tcpObjectPullSession) exchange(ctx context.Context, request *gossip.ObjectPullRequest) (*gossip.ObjectPullResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return nil, err
	}
	if len(s.pending) >= tcpObjectPullQueue {
		s.mu.Unlock()
		return nil, ErrGossipObjectPullQueueFull
	}
	s.nextID++
	id := s.nextID
	reply := make(chan *gossip.ObjectPullResponse, 1)
	s.pending[id] = reply
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
	}()

	select {
	case s.sent <- tcpObjectPullWrite{frame: gossip.ObjectPullFrame{ID: id, Request: request}}:
	case <-s.done:
		return nil, s.failure()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case response := <-reply:
		return response, nil
	case <-s.done:
		// A peer can close immediately after its final complete response.
		select {
		case response := <-reply:
			return response, nil
		default:
			return nil, s.failure()
		}
	case <-ctx.Done():
		if request.Type != gossip.ObjectPullCatalogPage && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			s.close(errTCPObjectPullDisconnected)
		}
		return nil, ctx.Err()
	}
}

func (s *tcpObjectPullSession) run(ctx context.Context, serve chan struct{}, respond func(*gossip.ObjectPullRequest) *gossip.ObjectPullResponse) {
	stop := context.AfterFunc(ctx, func() { s.close(context.Canceled) })
	defer stop()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-s.done:
				return
			case item := <-s.sent:
				err := s.write(item, serve, respond)
				if err != nil {
					if isGossipTCPNetworkFailure(err) {
						err = fmt.Errorf("%w: %v", errTCPObjectPullDisconnected, err)
					}
					s.close(err)
					return
				}
			}
		}
	}()
	for {
		frame, err := gossip.ReadObjectPullFrame(s.conn)
		if err != nil {
			// Decode errors are protocol failures. EOF and socket errors can
			// use another path or the existing compatibility transport.
			if isGossipTCPNetworkFailure(err) {
				err = fmt.Errorf("%w: %v", errTCPObjectPullDisconnected, err)
			}
			s.close(err)
			break
		}
		if frame.Request != nil {
			select {
			case s.sent <- tcpObjectPullWrite{frame: frame, respond: true}:
				continue
			default:
				s.close(ErrGossipObjectPullQueueFull)
			}
			break
		}
		s.mu.Lock()
		if reply := s.pending[frame.ID]; reply != nil {
			delete(s.pending, frame.ID)
			reply <- frame.Response
		}
		s.mu.Unlock()
	}
	<-writerDone
}

// The reader only enqueues requests. Resolve and send a snapshot on the writer,
// bounding large in-flight responses across both connection directions.
func (s *tcpObjectPullSession) write(item tcpObjectPullWrite, serve chan struct{}, respond func(*gossip.ObjectPullRequest) *gossip.ObjectPullResponse) error {
	frame := item.frame
	if item.respond {
		select {
		case serve <- struct{}{}:
			defer func() { <-serve }()
			frame.Response = respond(frame.Request)
		default:
			frame.Response = &gossip.ObjectPullResponse{Error: ErrGossipObjectPullQueueFull.Error()}
		}
		frame.Request = nil
	}
	if err := s.conn.SetWriteDeadline(time.Now().Add(gossip.ObjectPullBudget)); err != nil {
		return err
	}
	return gossip.WriteObjectPullFrame(s.conn, frame)
}

// TLS uses net.OpError for alerts sent by the peer as well as socket errors.
// An alert indicates a protocol or authentication failure, not a broken route.
func isGossipTCPNetworkFailure(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" {
		return false
	}
	return isGossipObjectPullUnreachable(err) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
