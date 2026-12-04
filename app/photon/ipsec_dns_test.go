package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
	"github.com/HiggsNet/photon/pkg/transport/ipsec"
)

type testIPsecDNSResolver func(context.Context, string) ([]net.IPAddr, error)

func (resolve testIPsecDNSResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return resolve(ctx, host)
}

func TestIPsecDNSRefreshReusesAnswersAndPublishesChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const host = "peer.example.com"
		type answer struct {
			addresses []net.IPAddr
			err       error
		}
		answers := make(chan answer)
		ctx, cancel := context.WithCancel(t.Context())
		cache := newIPsecDNSRefresh(ctx, testIPsecDNSResolver(func(ctx context.Context, _ string) ([]net.IPAddr, error) {
			select {
			case result := <-answers:
				return result.addresses, result.err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}), nil)
		defer func() {
			cancel()
			cache.workers.Wait()
		}()
		requireResult := func(want string, changed bool) {
			t.Helper()
			addresses, err := cache.view().LookupIPAddr(ctx, host)
			if want == "" {
				if len(addresses) != 0 || !errors.Is(err, ipsec.ErrDNSPending) {
					t.Fatalf("addresses = %v, error = %v, want pending lookup", addresses, err)
				}
			} else if len(addresses) != 1 || addresses[0].String() != want || err != nil {
				t.Fatalf("addresses = %v, error = %v, want %s", addresses, err, want)
			}
			notified := false
			select {
			case <-cache.updates:
				notified = true
			default:
			}
			if notified != changed {
				t.Fatalf("notified = %v, want %v", notified, changed)
			}
		}
		send := func(result answer) {
			t.Helper()
			select {
			case answers <- result:
			case <-time.After(2 * ipsecDNSRefreshInterval):
				t.Fatal("background DNS refresh did not run")
			}
			synctest.Wait()
		}
		cache.watch(map[string]struct{}{host: {}})
		requireResult("", false)
		first := answer{addresses: []net.IPAddr{{IP: net.ParseIP("203.0.113.51")}}}
		send(first)
		requireResult("203.0.113.51", true)
		send(first)
		requireResult("203.0.113.51", false)
		failure := answer{err: &net.DNSError{IsTimeout: true}}
		for range 2 {
			send(failure)
			requireResult("203.0.113.51", false)
		}
		send(failure)
		requireResult("", true)
		send(answer{addresses: []net.IPAddr{{IP: net.ParseIP("203.0.113.52")}}})
		requireResult("203.0.113.52", true)
		cache.watch(nil)
		requireResult("", false)
	})
}

func TestDaemonIPsecColdDNSDoesNotWaitForSlowPeer(t *testing.T) {
	const slow, fast zone.ZonePath = "node-b.catofes.", "node-c.catofes."
	verified, checkpoint, runtime, config := buildTestDaemonOwners(t)
	verified.Network.Zones[fast] = zone.NewZoneState(fast, nil)
	now := time.Now()
	for peer, host := range map[zone.ZonePath]string{slow: "slow.example.com", fast: "fast.example.com"} {
		peerState := verified.Network.Zones[peer]
		addTestIPsecRecords(t, peerState, peer, now, ipsec.RoleIn)
		peerState.Records[ipsec.RecordKeyAddresses] = unsignedIPsecRecord(t, peer, ipsec.RecordKeyAddresses, ipsec.RecordTypeAddresses, ipsec.AddressRecord{
			Version: 1,
			Addresses: []ipsec.AddressAdvertisement{{
				ID: "dns", Source: ipsec.SourceManualDNS, Host: host,
				Family: ipsec.FamilyIPv4, Reachability: ipsec.ReachabilityPublic,
			}},
			UpdatedAt: now.Unix(),
		})
	}
	config.ListenAddr = "127.0.0.1:0"
	config.IPsec.Driver = "dry-run"
	config.IPsec.LinkGroups = []ipsec.LinkGroupSpec{{
		ID: "main", ConnectRules: []string{"strongswan://*.catofes.?role=in"},
		DefaultPathMode: ipsec.PathModeFamilyRedundant, AddressSourceOrder: []string{ipsec.SourceManualDNS},
	}}
	config.PublishEndpoints = false
	service := newDaemon(config, newState(nil, corestate.NewStoreWithCheckpoint(verified, checkpoint, nil, nil), runtime), time.Hour, time.Now)
	service.ControlSocketPath = ""
	dryRun := &ipsec.DryRunDriver{}
	installTestIPsecDrivers(service, dryRun, dryRun)

	slowStarted := make(chan struct{}, 1)
	slowFinished := make(chan error, 1)
	fastReply := make(chan struct{})
	service.ipsecDNSResolver = testIPsecDNSResolver(func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host == "slow.example.com" {
			slowStarted <- struct{}{}
			<-ctx.Done()
			slowFinished <- ctx.Err()
			return nil, ctx.Err()
		}
		select {
		case <-fastReply:
			return []net.IPAddr{{IP: net.ParseIP("203.0.113.51")}}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = service.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		if runErr != nil {
			t.Errorf("daemon: %v", runErr)
		}
		_ = service.Close()
	})

	select {
	case <-slowStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("slow peer was never queried on startup")
	}
	waitFor := func(check func(map[string]ipsec.LinkInstance, *ipsecObservationSummary) bool) {
		t.Helper()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			instances, observation := readTestIPsecObservation(service)
			if observation != nil && check(instances, observation) {
				return
			}
			select {
			case <-ticker.C:
			case <-timer.C:
				t.Fatalf("unexpected IPsec observation: %+v", observation)
			}
		}
	}
	waitFor(func(_ map[string]ipsec.LinkInstance, observation *ipsecObservationSummary) bool {
		return len(observation.Desired) == 0 && hasDebugSkip(observation.Skipped, slow, ipsec.SkipDNSPending) &&
			hasDebugSkip(observation.Skipped, fast, ipsec.SkipDNSPending)
	})
	releasedAt := time.Now()
	close(fastReply)
	waitFor(func(instances map[string]ipsec.LinkInstance, observation *ipsecObservationSummary) bool {
		if observation.LastFailure != nil || len(observation.Desired) != 1 || observation.Desired[0].PeerZone != fast {
			return false
		}
		return instances[observation.Desired[0].InstanceID].ActualState == ipsec.LinkStateConnecting &&
			hasDebugSkip(observation.Skipped, slow, ipsec.SkipDNSPending)
	})
	t.Logf("fast peer reached connecting %s after its DNS answer was released", time.Since(releasedAt))
	select {
	case err := <-slowFinished:
		t.Fatalf("fast peer had to wait for the slow query to finish: %v", err)
	default:
	}
	select {
	case err := <-slowFinished:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("slow query ended with %v, want deadline exceeded", err)
		}
	case <-time.After(ipsecDNSQueryTimeout + time.Second):
		t.Fatal("slow query did not respect its deadline")
	}
}
