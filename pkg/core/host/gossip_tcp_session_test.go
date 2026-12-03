package host

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
)

func TestGossipTCPRequestProgressAndDeadline(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		progress bool
		budget   time.Duration
		elapsed  time.Duration
		success  bool
	}{
		{name: "stalled stream", budget: 45 * time.Second, elapsed: 5 * time.Second},
		{name: "slow response with progress", progress: true, budget: 45 * time.Second, elapsed: 12 * time.Second, success: true},
		{name: "absolute limit despite progress", progress: true, budget: 9 * time.Second, elapsed: 9 * time.Second},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				session := &tcpSession{
					connected: start,
					sent:      make(chan tcpWrite),
					done:      make(chan struct{}),
					pending:   make(map[uint64]chan *gossip.ObjectPullResponse),
				}
				ctx, cancel := context.WithTimeout(t.Context(), scenario.budget)
				defer cancel()
				go func() {
					request := <-session.sent
					if !scenario.progress {
						return
					}
					ticker := time.NewTicker(4 * time.Second)
					defer ticker.Stop()
					for range 3 {
						select {
						case <-ctx.Done():
							return
						case <-ticker.C:
							session.lastRead.Store(int64(time.Since(start)))
						}
					}
					session.mu.Lock()
					defer session.mu.Unlock()
					if reply := session.pending[request.frame.ID]; reply != nil {
						reply <- &gossip.ObjectPullResponse{OK: true}
					}
				}()
				response, err := session.exchange(ctx, &gossip.ObjectPullRequest{Type: gossip.ObjectPullCatalogPage}, 5*time.Second)
				if scenario.success {
					if err != nil || response == nil || !response.OK {
						t.Fatalf("response=%+v err=%v", response, err)
					}
				} else if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("expected timeout, response=%+v err=%v", response, err)
				}
				if elapsed := time.Since(start); elapsed != scenario.elapsed {
					t.Fatalf("elapsed=%s, want %s", elapsed, scenario.elapsed)
				}
			})
		})
	}
}
