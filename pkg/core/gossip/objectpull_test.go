package gossip

import (
	"bytes"
	"net"
	"testing"

	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
)

func TestObjectPullRequestRoundTrip(t *testing.T) {
	req := &ObjectPullRequest{
		Type: ObjectPullZone,
		Zone: "catofes.",
	}
	data, err := EncodeObjectPullRequest(req)
	if err != nil {
		t.Fatalf("EncodeObjectPullRequest: %v", err)
	}
	if len(data) < 4 {
		t.Fatalf("data too short")
	}
	got, err := DecodeObjectPullRequest(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecodeObjectPullRequest: %v", err)
	}
	if got.Type != ObjectPullZone || got.Zone != "catofes." {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestObjectPullExchangeUsesCommonClientAndServerProtocol(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	serveErr := make(chan error, 1)
	go func() {
		request, err := DecodeObjectPullRequest(server)
		if err != nil {
			serveErr <- err
			return
		}
		response := &ObjectPullResponse{OK: request.Type == ObjectPullZone && request.Zone == "catofes.",
			Snapshot: &corestate.ZoneSnapshot{Zone: request.Zone}}
		serveErr <- WriteObjectPullResponse(server, response)
	}()

	response, err := ExchangeObjectPull(client, &ObjectPullRequest{Type: ObjectPullZone, Zone: "catofes."})
	if err != nil {
		t.Fatalf("ExchangeObjectPull: %v", err)
	}
	if response == nil || !response.OK || response.Snapshot == nil || response.Snapshot.Zone != "catofes." {
		t.Fatalf("response = %#v", response)
	}
	if err := <-serveErr; err != nil {
		t.Fatalf("serve response: %v", err)
	}
}

func TestObjectPullResponseRoundTrip(t *testing.T) {
	resp := &ObjectPullResponse{
		OK: true,
		Snapshot: &corestate.ZoneSnapshot{
			Zone: "catofes.",
			Authority: &zone.ZoneAuthority{
				Zone:      "catofes.",
				Epoch:     1,
				Threshold: 1,
			},
		},
	}
	data, err := EncodeObjectPullResponse(resp)
	if err != nil {
		t.Fatalf("EncodeObjectPullResponse: %v", err)
	}
	got, err := DecodeObjectPullResponse(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecodeObjectPullResponse: %v", err)
	}
	if !got.OK || got.Snapshot == nil || got.Snapshot.Zone != "catofes." {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if got.FrameBytes != len(data) || got.QuotaBytes != len(data) {
		t.Fatalf("short response sizes = frame %d, quota %d, want %d", got.FrameBytes, got.QuotaBytes, len(data))
	}
}

func TestObjectPullStreamMeasuresResponseWithoutCountingEnvelopeAgainstQuota(t *testing.T) {
	const quotaLimit = 8 << 20
	record := &zone.Record{Value: make([]byte, 1<<16)}
	response := &ObjectPullResponse{OK: true, Snapshot: &corestate.ZoneSnapshot{
		Zone: "catofes.", Records: map[string]*zone.Record{"large": record},
	}}
	// Both byte strings use the same MessagePack length field width.
	sample, err := EncodeObjectPullResponse(response)
	if err != nil {
		t.Fatal(err)
	}
	record.Value = make([]byte, quotaLimit-len(sample)+len(record.Value))

	var wire bytes.Buffer
	if err := WriteObjectPullFrame(&wire, ObjectPullFrame{ID: 42, Response: response}); err != nil {
		t.Fatal(err)
	}
	frameBytes := wire.Len()
	frame, err := ReadObjectPullFrame(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if frame.Response == nil || frame.Response.FrameBytes != frameBytes || frame.Response.QuotaBytes != quotaLimit || frameBytes <= quotaLimit {
		t.Fatalf("long response sizes: frame %d, response %+v", frameBytes, frame.Response)
	}
}
