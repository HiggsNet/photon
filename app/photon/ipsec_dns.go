package main

import (
	"context"
	"errors"
	"hash/fnv"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/transport/ipsec"
)

const (
	ipsecDNSConcurrency     = 4
	ipsecDNSQueryTimeout    = 3 * time.Second
	ipsecDNSRefreshInterval = 30 * time.Second
)

type ipsecDNSRefresh struct {
	ctx      context.Context
	upstream ipsec.DNSResolver
	log      func(string, string, map[string]any)
	slots    chan struct{}
	updates  chan struct{}
	workers  sync.WaitGroup
	mu       sync.Mutex
	hosts    map[string]*ipsecDNSHost
}

type ipsecDNSHost struct {
	cancel context.CancelFunc
	result ipsecDNSResult
}

type ipsecDNSResult struct {
	addresses []net.IPAddr
	absent    bool
}

type ipsecDNSView struct {
	results map[string]ipsecDNSResult
	hosts   map[string]struct{}
}

func newIPsecDNSRefresh(ctx context.Context, upstream ipsec.DNSResolver, log func(string, string, map[string]any)) *ipsecDNSRefresh {
	if upstream == nil {
		upstream = net.DefaultResolver
	}
	return &ipsecDNSRefresh{
		ctx: ctx, upstream: upstream, log: log,
		slots: make(chan struct{}, ipsecDNSConcurrency), updates: make(chan struct{}, 1),
		hosts: make(map[string]*ipsecDNSHost),
	}
}

func (r *ipsecDNSRefresh) view() *ipsecDNSView {
	r.mu.Lock()
	defer r.mu.Unlock()
	view := &ipsecDNSView{results: make(map[string]ipsecDNSResult, len(r.hosts)), hosts: make(map[string]struct{}, len(r.hosts))}
	for name, host := range r.hosts {
		view.results[name] = host.result
	}
	return view
}

func (v *ipsecDNSView) LookupIPAddr(_ context.Context, name string) ([]net.IPAddr, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	v.hosts[name] = struct{}{}
	result := v.results[name]
	if len(result.addresses) != 0 {
		addresses := make([]net.IPAddr, len(result.addresses))
		for i, address := range result.addresses {
			addresses[i] = net.IPAddr{IP: slices.Clone(address.IP), Zone: address.Zone}
		}
		return addresses, nil
	}
	if result.absent {
		return nil, &net.DNSError{Name: name, Err: "no addresses", IsNotFound: true}
	}
	return nil, ipsec.ErrDNSPending
}

func (r *ipsecDNSRefresh) watch(names map[string]struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, host := range r.hosts {
		if _, wanted := names[name]; !wanted {
			host.cancel()
			delete(r.hosts, name)
		}
	}
	for name := range names {
		if r.hosts[name] != nil {
			continue
		}
		ctx, cancel := context.WithCancel(r.ctx)
		host := &ipsecDNSHost{cancel: cancel}
		r.hosts[name] = host
		r.workers.Go(func() { r.refreshHost(ctx, name, host) })
	}
}

// Treat a per-query deadline as a temporary resolver failure so the existing
// per-family hold-down can still use earlier answers.
type ipsecDNSQuery struct {
	upstream ipsec.DNSResolver
	err      error
}

func (q *ipsecDNSQuery) LookupIPAddr(ctx context.Context, name string) ([]net.IPAddr, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, ipsecDNSQueryTimeout)
	defer cancel()
	addresses, err := q.upstream.LookupIPAddr(lookupCtx, name)
	if errors.Is(lookupCtx.Err(), context.DeadlineExceeded) {
		addresses, err = nil, &net.DNSError{Name: name, Err: context.DeadlineExceeded.Error(), IsTimeout: true, IsTemporary: true}
	}
	q.err = err
	return addresses, err
}

func (r *ipsecDNSRefresh) refreshHost(ctx context.Context, name string, host *ipsecDNSHost) {
	query := ipsecDNSQuery{upstream: r.upstream}
	holdDown := ipsec.NewDNSFamilyHoldDownResolver(&query, ipsec.DNSFamilyHoldDownOptions{})
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(name))
	jitter := time.Duration(hash.Sum32()%5000) * time.Millisecond
	retry := 5 * time.Second
	for {
		select {
		case r.slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		if ctx.Err() != nil {
			<-r.slots
			return
		}
		start := time.Now()
		// Capture the upstream outcome even when hold-down serves an older answer.
		addresses, err := holdDown.LookupIPAddr(ctx, name)
		<-r.slots
		if ctx.Err() != nil {
			return
		}
		result := ipsecDNSResult{addresses: addresses}
		var dnsErr *net.DNSError
		result.absent = len(addresses) == 0 && (err == nil || errors.As(err, &dnsErr) && dnsErr.IsNotFound)
		if r.log != nil {
			r.log("ipsec", "dns_refresh", map[string]any{
				"host": name, "elapsed_ms": time.Since(start).Milliseconds(),
				"usable_addresses": len(addresses), "error": query.err,
			})
		}
		r.publishDNSResult(name, host, result)
		delay := ipsecDNSRefreshInterval
		if query.err != nil {
			delay = retry
			retry = min(retry*2, ipsecDNSRefreshInterval)
		} else {
			retry = 5 * time.Second
		}
		timer := time.NewTimer(delay + jitter)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

func (r *ipsecDNSRefresh) publishDNSResult(name string, host *ipsecDNSHost, result ipsecDNSResult) {
	slices.SortFunc(result.addresses, func(a, b net.IPAddr) int { return strings.Compare(a.String(), b.String()) })
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hosts[name] != host {
		return
	}
	old := host.result
	host.result = result
	if old.absent == result.absent && slices.EqualFunc(old.addresses, result.addresses, func(a, b net.IPAddr) bool {
		return a.Zone == b.Zone && a.IP.Equal(b.IP)
	}) {
		return
	}
	select {
	case r.updates <- struct{}{}:
	default:
	}
}
