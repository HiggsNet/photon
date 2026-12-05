package gossip

import (
	"context"
	"errors"
	"math"
	"math/bits"
	"sync"
	"time"
)

var ErrQuotaExceeded = errors.New("gossip peer quota exceeded")

const (
	defaultQuotaByteRate   = 256 << 10
	defaultQuotaObjectRate = 128
)

type QuotaConfig struct {
	ByteRate    int64
	ByteBurst   int64
	ObjectRate  int64
	ObjectBurst int64
	PeerTTL     time.Duration
}

// TransferBudget allows a paced transfer to drain at the configured rates,
// allowing both peers' bounded pull windows to share the bidirectional quota,
// followed by the ordinary repair retention window.
func (config QuotaConfig) TransferBudget(bytes, objects int64) time.Duration {
	byteRate, objectRate := config.ByteRate, config.ObjectRate
	if byteRate <= 0 {
		byteRate = defaultQuotaByteRate
	}
	if objectRate <= 0 {
		objectRate = defaultQuotaObjectRate
	}
	seconds := max((bytes+byteRate-1)/byteRate, (objects+objectRate-1)/objectRate)
	return 2*maxSessionObjectPulls*time.Duration(seconds)*time.Second + ChunkTransferTTL
}

type QuotaExceededError struct {
	Direction          string
	MessageType        MessageType
	PeerID             string
	RequestedBytes     int64
	RequestedObjects   int64
	AvailableBytes     int64
	AvailableObjects   int64
	ByteRate           int64
	ByteBurst          int64
	ObjectRate         int64
	ObjectBurst        int64
	LastRefillUnixNano int64
}

func (e *QuotaExceededError) Error() string {
	return ErrQuotaExceeded.Error()
}

func (e *QuotaExceededError) Unwrap() error {
	return ErrQuotaExceeded
}

type PeerQuotas struct {
	config    QuotaConfig
	mu        sync.Mutex
	peers     map[string]*quotaBucket
	nextPrune time.Time
}

type quotaBucket struct {
	bytes                          int64
	objects                        int64
	last                           time.Time
	byteRemainder, objectRemainder int64
}

func NewPeerQuotas(config QuotaConfig) *PeerQuotas {
	if config.ByteRate <= 0 {
		config.ByteRate = defaultQuotaByteRate
	}
	if config.ByteBurst <= 0 {
		config.ByteBurst = config.ByteRate
	}
	if config.ObjectRate <= 0 {
		config.ObjectRate = defaultQuotaObjectRate
	}
	if config.ObjectBurst <= 0 {
		config.ObjectBurst = config.ObjectRate
	}
	if config.PeerTTL <= 0 {
		config.PeerTTL = 10 * time.Minute
	}
	return &PeerQuotas{
		config: config,
		peers:  make(map[string]*quotaBucket),
	}
}

func (pq *PeerQuotas) Allow(peerID string, bytes int64, objects int64, now time.Time) error {
	if pq == nil {
		return nil
	}
	if bytes < 0 || objects < 0 {
		return ErrQuotaExceeded
	}
	pq.mu.Lock()
	defer pq.mu.Unlock()
	pq.pruneExpired(now)
	bucket := pq.peers[peerID]
	if bucket == nil {
		bucket = &quotaBucket{
			bytes:   pq.config.ByteBurst,
			objects: pq.config.ObjectBurst,
			last:    now,
		}
		pq.peers[peerID] = bucket
	}
	pq.refill(bucket, now)
	if bytes > bucket.bytes || objects > bucket.objects {
		return &QuotaExceededError{
			PeerID:             peerID,
			RequestedBytes:     bytes,
			RequestedObjects:   objects,
			AvailableBytes:     bucket.bytes,
			AvailableObjects:   bucket.objects,
			ByteRate:           pq.config.ByteRate,
			ByteBurst:          pq.config.ByteBurst,
			ObjectRate:         pq.config.ObjectRate,
			ObjectBurst:        pq.config.ObjectBurst,
			LastRefillUnixNano: bucket.last.UnixNano(),
		}
	}
	bucket.bytes -= bytes
	bucket.objects -= objects
	return nil
}

// Wait consumes quota when it becomes available or the context ends.
// Requests that cannot fit in a full bucket fail immediately.
func (pq *PeerQuotas) Wait(ctx context.Context, peerID string, bytes, objects int64) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := pq.Allow(peerID, bytes, objects, time.Now())
		var quota *QuotaExceededError
		if !errors.As(err, &quota) || bytes > quota.ByteBurst || objects > quota.ObjectBurst {
			return err
		}
		byteWait := float64(bytes-quota.AvailableBytes) / float64(quota.ByteRate)
		objectWait := float64(objects-quota.AvailableObjects) / float64(quota.ObjectRate)
		// Bound the duration conversion even for very large configured bursts.
		delay := time.Duration(math.Ceil(min(max(byteWait, objectWait), 1) * float64(time.Second)))
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (pq *PeerQuotas) pruneExpired(now time.Time) {
	if pq == nil || pq.config.PeerTTL <= 0 || now.Before(pq.nextPrune) {
		return
	}
	pruneInterval := pq.config.PeerTTL / 2
	if pruneInterval <= 0 {
		pruneInterval = time.Second
	} else if pq.config.PeerTTL >= 2*time.Minute && pruneInterval < time.Minute {
		pruneInterval = time.Minute
	}
	pq.nextPrune = now.Add(pruneInterval)
	cutoff := now.Add(-pq.config.PeerTTL)
	for peerID, bucket := range pq.peers {
		if bucket == nil || bucket.last.Before(cutoff) {
			delete(pq.peers, peerID)
		}
	}
}

func (pq *PeerQuotas) refill(bucket *quotaBucket, now time.Time) {
	if !now.After(bucket.last) {
		return
	}
	elapsed := uint64(now.Sub(bucket.last))
	bucket.bytes, bucket.byteRemainder = refillTokens(bucket.bytes, bucket.byteRemainder, pq.config.ByteRate, pq.config.ByteBurst, elapsed)
	bucket.objects, bucket.objectRemainder = refillTokens(bucket.objects, bucket.objectRemainder, pq.config.ObjectRate, pq.config.ObjectBurst, elapsed)
	bucket.last = now
}

// Keep the fractional token numerator across checks, including rejected and
// zero-cost checks. A full bucket discards excess credit. The wide product
// also handles long idle periods and large configured rates without overflow.
func refillTokens(balance, remainder, rate, burst int64, elapsed uint64) (int64, int64) {
	hi, lo := bits.Mul64(elapsed, uint64(rate))
	lo, carry := bits.Add64(lo, uint64(remainder), 0)
	hi += carry
	if hi >= uint64(time.Second) {
		return burst, 0
	}
	added, fraction := bits.Div64(hi, lo, uint64(time.Second))
	if added >= uint64(burst-balance) {
		return burst, 0
	}
	return balance + int64(added), int64(fraction)
}
