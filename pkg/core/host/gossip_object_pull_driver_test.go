package host

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
)

type memoryObjectPullClient struct {
	response *gossip.ObjectPullResponse
	err      error
	addr     string
	request  *gossip.ObjectPullRequest
}

func (client *memoryObjectPullClient) Exchange(_ context.Context, addr string, request *gossip.ObjectPullRequest) (*gossip.ObjectPullResponse, error) {
	client.addr = addr
	client.request = request
	return client.response, client.err
}

func TestObjectPullDriverResolvesValidatesAndObserves(t *testing.T) {
	now := time.Unix(1000, 0)
	snapshot := &corestate.ZoneSnapshot{Zone: "node-a."}
	client := &memoryObjectPullClient{response: &gossip.ObjectPullResponse{OK: true, Snapshot: snapshot, FrameBytes: 100, QuotaBytes: 100}}
	executor := NewTCPObjectPullClient(TCPClientConfig{
		Client: client,
		Now:    func() time.Time { return now },
		Discovery: func(peerID string) GossipDiscoveryInput {
			if peerID != "peer-a" {
				t.Fatalf("discovery peer = %q, want peer-a", peerID)
			}
			return GossipDiscoveryInput{
				Network:   zone.NewNetworkState(),
				Bootstrap: map[string]*net.UDPAddr{"peer-a": {IP: net.ParseIP("192.0.2.10"), Port: 33434}},
			}
		},
	})
	completion := executor.PullObject(t.Context(), gossip.StartObjectPullAction{PeerID: "peer-a", Zone: "node-a."})
	if completion.Err != nil || completion.Snapshot != snapshot {
		t.Fatalf("completion = %#v", completion)
	}
	if client.addr != "192.0.2.10:33434" || client.request == nil || client.request.Zone != "node-a." {
		t.Fatalf("client exchange = addr %q request %#v", client.addr, client.request)
	}
	if completion.Bytes != 100 || completion.Addr != client.addr || completion.Unreachable {
		t.Fatalf("completion diagnostics = %#v", completion)
	}
}

func TestObjectPullDriverRejectsMissingAddressAndInvalidResponse(t *testing.T) {
	executor := NewTCPObjectPullClient(TCPClientConfig{
		Client: &memoryObjectPullClient{},
		Discovery: func(peerID string) GossipDiscoveryInput {
			if peerID == "unknown" {
				return GossipDiscoveryInput{Network: zone.NewNetworkState()}
			}
			return GossipDiscoveryInput{}
		},
	})
	action := gossip.StartObjectPullAction{PeerID: "peer-a", Zone: "node-a."}
	localFailure := executor.PullObject(t.Context(), action)
	if localFailure.Err == nil || localFailure.Unreachable {
		t.Fatalf("missing local state classified as unreachable: %#v", localFailure)
	}
	completion := executor.PullObject(t.Context(), gossip.StartObjectPullAction{PeerID: "unknown", Zone: "node-a."})
	if completion.Err == nil {
		t.Fatal("missing address succeeded")
	}

	wantErr := errors.New("dial failed")
	client := &memoryObjectPullClient{err: wantErr}
	executor = NewTCPObjectPullClient(TCPClientConfig{Client: client, Discovery: objectPullTestDiscovery})
	completion = executor.PullObject(t.Context(), action)
	if !errors.Is(completion.Err, wantErr) {
		t.Fatalf("error = %v, want %v", completion.Err, wantErr)
	}
}

func TestGossipObjectPullCancellationIsNotUnreachable(t *testing.T) {
	err := &net.OpError{Op: "dial", Net: "tcp", Err: context.Canceled}
	if isGossipObjectPullUnreachable(err) {
		t.Fatal("cancellation triggered transport fallback")
	}
}

func TestObjectPullDriverRejectsWrongZone(t *testing.T) {
	executor := NewTCPObjectPullClient(TCPClientConfig{
		Client: &memoryObjectPullClient{response: &gossip.ObjectPullResponse{
			OK: true, Snapshot: &corestate.ZoneSnapshot{Zone: "other."},
		}},
		Discovery: objectPullTestDiscovery,
	})
	completion := executor.PullObject(t.Context(), gossip.StartObjectPullAction{PeerID: "peer-a", Zone: "node-a."})
	if completion.Err == nil {
		t.Fatal("wrong-zone response succeeded")
	}
}

func objectPullTestDiscovery(peerID string) GossipDiscoveryInput {
	return GossipDiscoveryInput{
		Network:   zone.NewNetworkState(),
		Bootstrap: map[string]*net.UDPAddr{peerID: {IP: net.ParseIP("127.0.0.1"), Port: 1}},
	}
}

func TestObjectPullDriverQuotaAccountsBytesAndObjects(t *testing.T) {
	now := time.Unix(1000, 0)
	executor := NewTCPObjectPullClient(TCPClientConfig{Quota: gossip.QuotaConfig{
		ByteRate: 1, ByteBurst: 8, ObjectRate: 1, ObjectBurst: 1,
	}})
	if err := executor.accountRequest(t.Context(), "peer-a", 4, now); err != nil {
		t.Fatalf("allow(first): %v", err)
	}
	if err := executor.accountRequest(t.Context(), "peer-a", 1, now); !errors.Is(err, gossip.ErrQuotaExceeded) {
		t.Fatalf("allow(over objects) = %v, want ErrQuotaExceeded", err)
	}
	if err := executor.accountRequest(t.Context(), "peer-a", 9, now.Add(2*time.Second)); !errors.Is(err, gossip.ErrQuotaExceeded) {
		t.Fatalf("allow(over bytes) = %v, want ErrQuotaExceeded", err)
	}
	var result tcpExchangeResult
	response := &gossip.ObjectPullResponse{FrameBytes: 12, QuotaBytes: 8}
	if err := executor.accountResponse(t.Context(), "peer-b", response, &result, now); err != nil || result.bytes != 12 {
		t.Fatalf("response accounting = %+v, %v", result, err)
	}
}
