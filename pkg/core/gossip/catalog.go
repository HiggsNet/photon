package gossip

import (
	"fmt"
	"math"
	"slices"
	"strconv"

	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/vmihailenco/msgpack/v5"
)

var ErrCatalogPageTooLarge = fmt.Errorf("catalog page exceeds transport budget")

// CatalogPageForDigests builds a page that remains within budget after
// Transport.Send installs senderPeerID and full-width nonce/timestamp fields.
func CatalogPageForDigests(entries []corestate.ZoneDigest, cursor string, budget int, senderPeerID string) (*corestate.CatalogPage, error) {
	if budget <= 0 {
		budget = DefaultDatagramBudget
	}
	return catalogPageForDigests(entries, cursor, budget, func(page *corestate.CatalogPage) (int, error) {
		return WireEncodeSizeForPeer(&Message{Type: MessageCatalogPage, CatalogPage: page}, senderPeerID)
	})
}

// CatalogPageForTCP returns the entire remaining catalog when it fits in an
// object-pull response frame. The cursor has the same meaning as on UDP.
func CatalogPageForTCP(entries []corestate.ZoneDigest, cursor string) (*corestate.CatalogPage, error) {
	return catalogPageForDigests(entries, cursor, maxObjectPullFrame, tcpCatalogPayloadSize)
}

func tcpCatalogPayloadSize(page *corestate.CatalogPage) (int, error) {
	var size catalogByteCount
	encoder := msgpack.NewEncoder(&size)
	err := encoder.Encode(&ObjectPullFrame{
		ID:       math.MaxUint64,
		Response: &ObjectPullResponse{OK: true, CatalogPage: page},
	})
	return int(size), err
}

func catalogPageForDigests(entries []corestate.ZoneDigest, cursor string, budget int, wireSize func(*corestate.CatalogPage) (int, error)) (*corestate.CatalogPage, error) {
	start, err := parseCatalogCursor(cursor, len(entries))
	if err != nil {
		return nil, err
	}
	page := &corestate.CatalogPage{CatalogRoot: corestate.CatalogRoot(entries)}
	base, err := wireSize(page)
	if err != nil {
		return nil, err
	}
	if start == len(entries) {
		if base > budget {
			return nil, fmt.Errorf("%w: cursor=%q bytes=%d limit=%d", ErrCatalogPageTooLarge, cursor, base, budget)
		}
		return page, nil
	}
	page.NextCursor = "0"
	withCursor, err := wireSize(page)
	if err != nil {
		return nil, err
	}
	page.NextCursor = ""
	cursorOverhead := withCursor - base - 1

	var count catalogByteCount
	encoder := msgpack.NewEncoder(&count)
	var cursorBuffer [20]byte
	entryBytes := 0
	end, firstSize := start, 0
	for i := start; i < len(entries); i++ {
		count = 0
		if err := encoder.Encode(&entries[i]); err != nil {
			return nil, err
		}
		// The envelope's nil entries field and an empty array each use one
		// byte. Decimal cursors fit the same MessagePack string header as "0".
		entryBytes += int(count)
		count = 0
		if err := encoder.EncodeArrayLen(i + 1 - start); err != nil {
			return nil, err
		}
		withoutCursor := base + entryBytes + int(count) - 1
		size := withoutCursor
		if i+1 < len(entries) {
			digits := strconv.AppendInt(cursorBuffer[:0], int64(i+1), 10)
			size += cursorOverhead + len(digits)
		}
		if i == start {
			firstSize = size
		}
		if size <= budget {
			end = i + 1
		}
		// A later candidate could fit by omitting the cursor on the final page.
		if withoutCursor > budget {
			break
		}
	}
	if end == start {
		return nil, fmt.Errorf("%w: cursor=%q zone=%s bytes=%d limit=%d", ErrCatalogPageTooLarge, cursor, entries[start].Zone, firstSize, budget)
	}
	page.Entries = slices.Clone(entries[start:end])
	if end < len(entries) {
		page.NextCursor = strconv.Itoa(end)
	}
	if err := validateCatalogPage(page); err != nil {
		return nil, err
	}
	return page, nil
}

type catalogByteCount int

func (size *catalogByteCount) Write(data []byte) (int, error) {
	*size += catalogByteCount(len(data))
	return len(data), nil
}

func (size *catalogByteCount) WriteByte(byte) error {
	*size += 1
	return nil
}

func parseCatalogCursor(cursor string, length int) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(cursor)
	if err != nil || n < 0 || n > length {
		return 0, fmt.Errorf("invalid catalog cursor %q", cursor)
	}
	return n, nil
}
