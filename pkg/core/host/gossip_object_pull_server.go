package host

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

const (
	DefaultGossipObjectPullServerConnections  = 16
	DefaultGossipObjectPullConnectionDeadline = 10 * time.Second
)

var (
	ErrGossipObjectPullListenerRequired = errors.New("gossip object-pull listener is required")
	ErrGossipTCPAlreadyStarted          = errors.New("gossip TCP is already started")
)

func (p *tcpTransport) serve(maxConnections int, connectionDeadline time.Duration) {
	ctx, listener := p.ctx, p.listener
	var closeOnce sync.Once
	closeListener := func() { closeOnce.Do(func() { _ = listener.Close() }) }
	stopClose := context.AfterFunc(ctx, closeListener)
	defer stopClose()
	defer closeListener()

	slots := make(chan struct{}, maxConnections)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			_ = conn.Close()
			return
		default:
			_ = conn.Close()
			continue
		}
		p.wg.Go(func() {
			releaseSlot := true
			defer func() {
				if releaseSlot {
					<-slots
				}
			}()
			defer conn.Close()
			stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stopClose()
			deadline := time.Now().Add(connectionDeadline)
			_ = conn.SetDeadline(deadline)
			request, err := gossip.DecodeObjectPullRequest(conn)
			if err != nil {
				return
			}
			if p.dial != nil && request.Type == gossip.ObjectPullStream && request.Zone.Valid() {
				<-slots
				releaseSlot = false
				p.accept(ctx, conn, time.Now().Add(tcpConnectBudget), request.Zone.String())
				return
			}
			_ = gossip.WriteObjectPullResponse(conn, p.respond(request, false, p.now()))
		})
	}
}
