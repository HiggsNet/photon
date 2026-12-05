package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	"github.com/HiggsNet/photon/pkg/core/zone"
	photoncrypto "github.com/HiggsNet/photon/pkg/crypto"
)

// PeerHasRecord checks whether an authenticated Gossip peer has committed the
// given local record. It uses an existing TCP session and never falls back to
// an unauthenticated short pull.
func (driver *GossipDriver) PeerHasRecord(ctx context.Context, peerID string, record *zone.Record) (bool, error) {
	if record == nil || record.Zone.String() != driver.GossipConfig().PeerID {
		return false, errors.New("confirmation requires a record from the local Zone")
	}
	transport := driver.transport.tcpForRead()
	reply, address, path, err := transport.exchangeLong(ctx, peerID, &gossip.ObjectPullRequest{
		Type: gossip.ObjectPullZone, Zone: record.Zone,
	}, 32+len(record.Zone), gossip.LongObjectPullBudget)
	if err != nil || reply == nil {
		return false, err
	}
	if err := transport.short.accountResponse(ctx, peerID, reply, &tcpExchangeResult{addr: address, path: path}, transport.now()); err != nil {
		return false, err
	}
	if !reply.OK {
		return false, nil
	}
	if reply.Snapshot == nil || reply.Snapshot.Zone != record.Zone {
		return false, fmt.Errorf("Gossip peer %s returned the wrong Zone snapshot", peerID)
	}
	remote := reply.Snapshot.Records[record.Key]
	return remote != nil && bytes.Equal(remote.Value, record.Value) &&
		bytes.Equal(photoncrypto.RecordHash(remote), photoncrypto.RecordHash(record)), nil
}
