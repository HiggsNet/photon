package proxyclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/HiggsNet/photon/pkg/core/gossip"
	"github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
	photoncrypto "github.com/HiggsNet/photon/pkg/crypto"
	"github.com/HiggsNet/photon/pkg/service"
	bolt "go.etcd.io/bbolt"
)

const (
	identityLease      = 48 * time.Hour
	identityCheckEvery = 250 * time.Millisecond
	identityRetryMin   = time.Second
	identityRetryMax   = 8 * time.Second
	identityDialBudget = 15 * time.Second
)

// ErrAdmissionPending indicates that the parent Zone authorization has yet to
// be accepted by this device.
var ErrAdmissionPending = errors.New("Photon device Zone is awaiting admission")

// ErrProxyIdentityMissing indicates that the proxy key has not been published.
var ErrProxyIdentityMissing = errors.New("Photon proxy identity has not been published")

var (
	proxyClientBucket = []byte("photon:proxy-client")
	proxySigningKey   = []byte("proxy-signing-key")
	proxyIdentityAck  = []byte("proxy-identity-ack")
)

// PushIdentity publishes the device proxy public key. The resulting Zone
// record must be read back from the bootstrap before PushIdentity succeeds.
// Retrying uses the same key and preserves a sufficiently fresh identity lease.
func (client *Client) PushIdentity(ctx context.Context) error {
	ctx, finish, err := client.beginRound(ctx)
	if err != nil {
		return err
	}
	defer finish()

	view := client.store.ReadView()
	pending := gossip.AutoJoinPending(view.State)
	clear(view.State.IdentityPrivateKey)
	if pending {
		return ErrAdmissionPending
	}
	now := time.Now()
	if client.store.IsZoneRevoked(client.config.Zone, now) {
		return zone.ErrZoneRevoked
	}
	key, err := client.proxyKey()
	if err != nil {
		return err
	}
	defer clear(key)
	record, err := client.stageIdentity(ctx, key, now)
	if err != nil {
		return err
	}
	if err := client.proxy.Refresh(ctx); err != nil {
		return err
	}
	_, err = client.runWithBootstrap(ctx, func(round *gossipRound) error {
		return client.confirmIdentity(round, record)
	})
	return err
}

func (client *Client) stageIdentity(ctx context.Context, key ed25519.PrivateKey, now time.Time) (*zone.Record, error) {
	value, err := json.Marshal(service.ProxyV2Identity{
		ProxyV2Lease: service.ProxyV2Lease{Active: true, ExpiresAt: now.Add(identityLease).Unix()},
		PublicKey:    base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
	})
	if err != nil {
		return nil, err
	}
	if _, err := client.store.ApplyLocalIntent(ctx, state.ProxyV2Intent{
		Publication: service.ProxyV2Publication{Records: []service.ProxyV2Record{{
			Key: service.ProxyV2IdentityKey, Type: service.ProxyV2IdentityType, Value: value,
		}}},
	}, now); err != nil {
		return nil, fmt.Errorf("sign local Photon proxy identity: %w", err)
	}
	record, err := client.localIdentity(now)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, errors.New("local Photon proxy identity is missing after publication")
	}
	return record, nil
}

func (client *Client) localIdentity(now time.Time) (*zone.Record, error) {
	view := client.store.ReadDiscoveryRecords(client.config.Zone.String(), service.ProxyV2IdentityKey)
	if view == nil {
		return nil, state.ErrVerifiedStoreClosed
	}
	if view.Network.IsZoneRevoked(client.config.Zone, now) {
		return nil, zone.ErrZoneRevoked
	}
	if local := view.Network.Zones[client.config.Zone]; local != nil {
		return local.Records[service.ProxyV2IdentityKey], nil
	}
	return nil, nil
}

// renewIdentity only maintains an identity previously published with this
// device's key. A first enrollment or a revoked identity requires a user action.
func (client *Client) renewIdentity(round *gossipRound) error {
	now := time.Now()
	record, err := client.localIdentity(now)
	if err != nil || record == nil {
		return err
	}
	body, lease, err := service.ParseProxyV2Record(service.ProxyV2Record{
		Key: record.Key, Type: record.Type, Value: record.Value,
	})
	if err != nil || !lease.Active {
		return err
	}
	key, err := client.readProxyKey()
	if errors.Is(err, ErrProxyIdentityMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	defer clear(key)
	if body.(*service.ProxyV2Identity).PublicKey != base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) {
		return nil
	}
	if lease.ExpiresAt-now.Unix() < int64(identityLease/(2*time.Second)) {
		record, err = client.stageIdentity(round.ctx, key, now)
		if err != nil {
			return err
		}
	}

	// Compare the signed record rather than only the key or expiry. A local
	// commit may have finished before a failed round or application shutdown.
	hash := photoncrypto.RecordHash(record)
	var confirmed bool
	if err := client.db.View(func(tx *bolt.Tx) error {
		confirmed = bytes.Equal(tx.Bucket(proxyClientBucket).Get(proxyIdentityAck), hash)
		return nil
	}); err != nil || confirmed {
		return err
	}
	return client.confirmIdentity(round, record)
}

func (client *Client) confirmIdentity(round *gossipRound, record *zone.Record) error {
	if err := round.publish(round.peerID, record); err != nil {
		return err
	}
	hash := photoncrypto.RecordHash(record)
	return client.db.Update(func(tx *bolt.Tx) (bool, error) {
		bucket := tx.Bucket(proxyClientBucket)
		if bytes.Equal(bucket.Get(proxyIdentityAck), hash) {
			return false, nil
		}
		return true, bucket.Put(proxyIdentityAck, hash)
	})
}

func (client *Client) proxyKey() (key ed25519.PrivateKey, err error) {
	err = client.db.Update(func(tx *bolt.Tx) (bool, error) {
		bucket, err := tx.CreateBucketIfNotExists(proxyClientBucket)
		if err != nil {
			return false, err
		}
		if existing := bucket.Get(proxySigningKey); existing != nil {
			key, err = cloneProxyKey(existing)
			return false, err
		}
		_, key, err = ed25519.GenerateKey(nil)
		if err != nil {
			return false, err
		}
		return true, bucket.Put(proxySigningKey, key)
	})
	if err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

func (client *Client) readProxyKey() (key ed25519.PrivateKey, err error) {
	err = client.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(proxyClientBucket)
		if bucket == nil {
			return ErrProxyIdentityMissing
		}
		var err error
		key, err = cloneProxyKey(bucket.Get(proxySigningKey))
		return err
	})
	return key, err
}

func cloneProxyKey(key []byte) (ed25519.PrivateKey, error) {
	if len(key) == 0 {
		return nil, ErrProxyIdentityMissing
	}
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key, ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])) {
		return nil, errors.New("stored Photon proxy signing key is invalid")
	}
	return bytes.Clone(key), nil
}

func (round *gossipRound) publish(peerID string, record *zone.Record) error {
	ctx, cancel := context.WithCancel(round.ctx)
	confirmed := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		confirmed <- round.confirmPublication(ctx, peerID, record)
	}()
	defer func() {
		cancel()
		<-done
	}()
	for {
		complete, err := round.handleNext(confirmed)
		if complete || err != nil {
			return err
		}
	}
}

func (round *gossipRound) confirmPublication(ctx context.Context, peerID string, record *zone.Record) error {
	ticker := time.NewTicker(identityCheckEvery)
	defer ticker.Stop()
	retry := identityRetryMin
	connectDeadline := time.Now().Add(identityDialBudget)
	var nextAttempt time.Time
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := round.driver.GossipTCPPeers()[peerID].Outbound
		now := time.Now()
		if path.State == "connected" && path.Protocol != gossip.ObjectPullCatalogALPN {
			return fmt.Errorf("bootstrap %s does not support Gossip catalog sessions", peerID)
		}
		if path.State != "connected" && !now.Before(connectDeadline) {
			return fmt.Errorf("waiting for bootstrap %s Gossip TCP session: %w", peerID, context.DeadlineExceeded)
		}
		if path.State == "connected" && !now.Before(nextAttempt) {
			if err := round.driver.Transport().UDP().Send(peerID, &gossip.Message{
				Type: gossip.MessagePing, Ping: &gossip.Ping{Summary: round.driver.GossipCatalogSummary()},
			}); err != nil {
				return fmt.Errorf("notify bootstrap of Photon proxy identity: %w", err)
			}
			received, err := round.driver.PeerHasRecord(ctx, peerID, record)
			if err != nil {
				return err
			}
			if received {
				return nil
			}
			nextAttempt = time.Now().Add(retry)
			retry = min(2*retry, identityRetryMax)
			connectDeadline = time.Now().Add(identityDialBudget)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
