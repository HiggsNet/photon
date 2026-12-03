package gossip

import (
	"bytes"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
	"testing"

	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
)

func TestCatalogPageForDigestsIsBoundedAndStable(t *testing.T) {
	var entries []corestate.ZoneDigest
	for i := range 80 {
		entries = append(entries, corestate.ZoneDigest{
			Zone:     zone.ZonePath("node-" + string(rune('a'+i%26)) + "-" + string(rune('a'+i/26)) + ".catofes."),
			RootHash: bytes.Repeat([]byte{byte(i)}, 32),
		})
	}

	page, err := CatalogPageForDigests(entries, "", 300, "node-a.catofes.")
	if err != nil {
		t.Fatalf("CatalogPageForDigests: %v", err)
	}
	if len(page.Entries) == 0 || page.NextCursor == "" {
		t.Fatalf("page entries=%d next=%q, want bounded non-final page", len(page.Entries), page.NextCursor)
	}
	size, err := WireEncodeSizeForPeer(&Message{Type: MessageCatalogPage, CatalogPage: page}, "node-a.catofes.")
	if err != nil {
		t.Fatalf("WireEncodeSize: %v", err)
	}
	if size > 300 {
		t.Fatalf("catalog page size=%d, want <= 300", size)
	}

	again, err := CatalogPageForDigests(entries, "", 300, "node-a.catofes.")
	if err != nil {
		t.Fatalf("CatalogPageForDigests again: %v", err)
	}
	if again.NextCursor != page.NextCursor || !bytes.Equal(again.CatalogRoot, page.CatalogRoot) {
		t.Fatalf("page is not stable: first=%q again=%q", page.NextCursor, again.NextCursor)
	}
}

func TestCatalogPageForDigestsAccountsForSenderEnvelope(t *testing.T) {
	var entries []corestate.ZoneDigest
	for i := range 80 {
		entries = append(entries, corestate.ZoneDigest{
			Zone:     zone.ZonePath("node-" + string(rune('a'+i%26)) + "-" + string(rune('a'+i/26)) + ".catofes."),
			RootHash: bytes.Repeat([]byte{byte(i)}, 32),
		})
	}

	const budget = 300
	const sender = "photon-unicom-pek.kxxoling."
	page, err := CatalogPageForDigests(entries, "", budget, sender)
	if err != nil {
		t.Fatalf("CatalogPageForDigests: %v", err)
	}
	data, err := MarshalMessage(&Message{
		Type:        MessageCatalogPage,
		PeerID:      sender,
		Nonce:       math.MaxUint64,
		Timestamp:   math.MaxInt64,
		CatalogPage: page,
	})
	if err != nil {
		t.Fatalf("MarshalMessage: %v", err)
	}
	if len(data) > budget {
		t.Fatalf("catalog page actual wire size=%d exceeds budget %d for sender %q", len(data), budget, sender)
	}
}

func TestCatalogPageForDigestsEmptyPage(t *testing.T) {
	entries := []corestate.ZoneDigest{{Zone: "catofes.", RootHash: []byte("root")}}
	page, err := CatalogPageForDigests(entries, "1", DefaultDatagramBudget, "node-a.catofes.")
	if err != nil {
		t.Fatalf("CatalogPageForDigests: %v", err)
	}
	if len(page.Entries) != 0 || page.NextCursor != "" {
		t.Fatalf("page = %+v, want empty terminal page", page)
	}
}

func TestCatalogPageForDigestsFailsClosedForOversizedEntry(t *testing.T) {
	entries := []corestate.ZoneDigest{{
		Zone:     zone.ZonePath("very-long-node-name-that-cannot-fit-small-budget.catofes."),
		RootHash: bytes.Repeat([]byte{1}, 32),
	}}
	_, err := CatalogPageForDigests(entries, "", 80, "node-a.catofes.")
	if !errors.Is(err, ErrCatalogPageTooLarge) {
		t.Fatalf("CatalogPageForDigests err=%v, want ErrCatalogPageTooLarge", err)
	}
}

func TestCatalogPageForDigestsExactBudget(t *testing.T) {
	entry := corestate.ZoneDigest{Zone: "node.catofes.", RootHash: make([]byte, 32)}
	entries := slices.Repeat([]corestate.ZoneDigest{entry}, 110)
	const start = 84
	const end = 100 // 16 entries and a three-digit cursor change the wire size.
	candidate := &corestate.CatalogPage{
		CatalogRoot: corestate.CatalogRoot(entries), Entries: entries[start:end], NextCursor: strconv.Itoa(end),
	}
	const sender = "node-a.catofes."
	budget, err := WireEncodeSizeForPeer(&Message{Type: MessageCatalogPage, CatalogPage: candidate}, sender)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct{ budget, end int }{{budget, end}, {budget - 1, end - 1}} {
		page, err := CatalogPageForDigests(entries, strconv.Itoa(start), scenario.budget, sender)
		if err != nil || page.NextCursor != strconv.Itoa(scenario.end) || len(page.Entries) != scenario.end-start {
			t.Fatalf("budget %d: page=%+v err=%v", scenario.budget, page, err)
		}
	}
}

func TestTCPCatalogPageStopsAtFrameLimitAndResumes(t *testing.T) {
	entry := corestate.ZoneDigest{Zone: "node.catofes.", RootHash: make([]byte, 32)}
	entries := slices.Repeat([]corestate.ZoneDigest{entry}, maxObjectPullFrame/len(entry.RootHash)+1)
	page, err := CatalogPageForTCP(entries, "")
	if err != nil {
		t.Fatal(err)
	}
	if page.NextCursor != strconv.Itoa(len(page.Entries)) || len(page.Entries) <= math.MaxUint16 {
		t.Fatalf("first page entries=%d, cursor=%q", len(page.Entries), page.NextCursor)
	}
	frame := ObjectPullFrame{ID: math.MaxUint64, Response: &ObjectPullResponse{OK: true, CatalogPage: page}}
	if err := WriteObjectPullFrame(io.Discard, frame); err != nil {
		t.Fatal(err)
	}
	next, err := CatalogPageForTCP(entries, page.NextCursor)
	if err != nil {
		t.Fatal(err)
	}
	if next.NextCursor != "" || len(page.Entries)+len(next.Entries) != len(entries) || !bytes.Equal(page.CatalogRoot, next.CatalogRoot) {
		t.Fatalf("first=%d next=%d cursor=%q", len(page.Entries), len(next.Entries), next.NextCursor)
	}
}

func TestCatalogSyncMessagesFitDatagramBudget(t *testing.T) {
	var digests []corestate.ZoneDigest
	for i := range 80 {
		digests = append(digests, corestate.ZoneDigest{
			Zone:     zone.ZonePath("node-" + string(rune('a'+i%26)) + "-" + string(rune('a'+i/26)) + ".catofes."),
			RootHash: bytes.Repeat([]byte{byte(i)}, 32),
		})
	}
	summary := corestate.CatalogSummaryForDigests(digests)
	if size, err := WireEncodeSizeForPeer(&Message{Type: MessagePing, Ping: &Ping{Summary: summary}}, "test-peer"); err != nil || size > DefaultDatagramBudget {
		t.Fatalf("catalog summary ping size=%d exceeds %d", size, DefaultDatagramBudget)
	}
	for cursor := ""; ; {
		page, err := CatalogPageForDigests(digests, cursor, DefaultDatagramBudget, "node-a.catofes.")
		if err != nil {
			t.Fatalf("CatalogPageForDigests(%q): %v", cursor, err)
		}
		if size, err := WireEncodeSizeForPeer(&Message{Type: MessageCatalogPage, CatalogPage: page}, "test-peer"); err != nil || size > DefaultDatagramBudget {
			t.Fatalf("catalog page size=%d exceeds %d", size, DefaultDatagramBudget)
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
}
