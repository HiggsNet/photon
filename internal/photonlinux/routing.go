package photonlinux

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/HiggsNet/photon/pkg/routing/bird"
	transportipsec "github.com/HiggsNet/photon/pkg/transport/ipsec"
)

// ErrBirdConfigCheck identifies a failed preflight before any config is installed.
var ErrBirdConfigCheck = errors.New("BIRD configuration preflight failed")

type UpstreamRouteSpec struct {
	NetNS          string
	Interface      string
	Prefixes       []netip.Prefix
	SourcePrefixes []netip.Prefix
	MeshIPv4LL     string
	MeshIPv6LL     string
}

type UpstreamRouteManager interface {
	EnsureRoutes(context.Context, UpstreamRouteSpec) error
}

type BirdClient interface {
	Status(context.Context) (*bird.BirdObservation, error)
	Configure(context.Context, string) error
	Raw(context.Context, string) (string, error)
}

func (r *LinuxDriver) EnsureRoutingVeth(ctx context.Context, spec bird.VethSpec) error {
	if r == nil || r.vethManager == nil {
		return fmt.Errorf("linux routing driver is not configured")
	}
	return r.vethManager.EnsureVethPair(ctx, spec)
}

func (r *LinuxDriver) EnsureUpstreamRoutes(ctx context.Context, spec UpstreamRouteSpec) error {
	if r == nil || r.upstreamRoutes == nil {
		return fmt.Errorf("linux routing driver is not configured")
	}
	return r.upstreamRoutes.EnsureRoutes(ctx, spec)
}

// WriteBirdConfig installs a candidate only after the target BIRD accepts it.
func (r *LinuxDriver) WriteBirdConfig(ctx context.Context, spec bird.BirdInstanceSpec, config []byte) error {
	manager := r.birdProcessManager(spec.NetNSName)
	if manager == nil {
		return fmt.Errorf("linux BIRD driver is not configured")
	}
	dir := filepath.Dir(spec.ConfigPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create BIRD config directory: %w", err)
	}
	candidate, err := os.CreateTemp(dir, ".bird-config-*")
	if err != nil {
		return fmt.Errorf("create candidate BIRD config: %w", err)
	}
	defer os.Remove(candidate.Name())
	_, writeErr := candidate.Write(config)
	closeErr := candidate.Close()
	if writeErr != nil {
		return fmt.Errorf("write candidate BIRD config: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close candidate BIRD config: %w", closeErr)
	}
	if err := manager.CheckConfig(ctx, spec, candidate.Name()); err != nil {
		return fmt.Errorf("%w for %s: %w", ErrBirdConfigCheck, spec.ConfigPath, err)
	}
	if err := os.Rename(candidate.Name(), spec.ConfigPath); err != nil {
		return fmt.Errorf("install BIRD config: %w", err)
	}
	return nil
}

func (r *LinuxDriver) BirdProcessStatus(ctx context.Context, netns string) (bool, *bird.ProcessExit) {
	manager := r.birdProcessManager(netns)
	if manager == nil {
		return false, nil
	}
	return manager.IsRunning(ctx), manager.LastExit()
}

func (r *LinuxDriver) StartBird(ctx context.Context, spec bird.BirdInstanceSpec) error {
	manager := r.birdProcessManager(spec.NetNSName)
	if manager == nil {
		return fmt.Errorf("linux BIRD driver is not configured")
	}
	return manager.Start(ctx, spec)
}

func (r *LinuxDriver) StopBird(ctx context.Context, spec bird.BirdInstanceSpec) error {
	manager := r.birdProcessManager(spec.NetNSName)
	if manager == nil {
		return nil
	}
	return manager.Stop(ctx, spec)
}

func (r *LinuxDriver) ConfigureBird(ctx context.Context, socketPath, configPath string) error {
	if r == nil {
		return fmt.Errorf("linux BIRD driver is not configured")
	}
	return r.birdClient(socketPath, nil).Configure(ctx, configPath)
}

func (r *LinuxDriver) ObserveBird(ctx context.Context, socketPath string, routeTables ...string) (*bird.BirdObservation, error) {
	if r == nil {
		return nil, fmt.Errorf("linux BIRD driver is not configured")
	}
	return r.birdClient(socketPath, routeTables).Status(ctx)
}

func (r *LinuxDriver) RawBird(ctx context.Context, socketPath, command string) (string, error) {
	if r == nil {
		return "", fmt.Errorf("linux BIRD driver is not configured")
	}
	return r.birdClient(socketPath, nil).Raw(ctx, command)
}

// KernelRoutes reads the live Linux FIB for one configured namespace and
// address family. Namespace resolution and command execution remain inside the
// Linux adapter rather than leaking into the CLI.
func (r *LinuxDriver) KernelRoutes(ctx context.Context, netns, family string) (string, string, error) {
	if r == nil {
		return "", "", fmt.Errorf("linux routing driver is not configured")
	}
	spec, ok := r.networkNamespace(netns)
	if !ok {
		return "", "", fmt.Errorf("namespace configuration not found")
	}
	name, args, err := kernelRouteCommand(spec, family)
	if err != nil {
		return namespaceLabel(spec), "", err
	}
	runner := r.kernelRouteRunner
	if runner == nil {
		runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		}
	}
	output, err := runner(ctx, name, args...)
	return namespaceLabel(spec), string(output), err
}

// KernelForwardingInterfaces includes every next hop in each routing table.
// Kernel-owned connected/local routes disappear with the interface itself.
func (r *LinuxDriver) KernelForwardingInterfaces(ctx context.Context, netns transportipsec.NetNSSpec) (map[string]bool, error) {
	runner := r.kernelRouteRunner
	if runner == nil {
		runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		}
	}
	result := make(map[string]bool)
	for _, family := range []string{"ipv4", "ipv6"} {
		name, args, err := kernelRouteCommand(netns, family, "-j")
		if err != nil {
			return nil, err
		}
		output, err := runner(ctx, name, append(args, "table", "all")...)
		if err != nil {
			return nil, fmt.Errorf("list %s routes: %w", family, err)
		}
		var routes []struct {
			Dev, Protocol, Gateway string
			Nexthops               []struct{ Dev string }
		}
		if err := json.Unmarshal(output, &routes); err != nil {
			return nil, fmt.Errorf("parse %s routes: %w", family, err)
		}
		for _, route := range routes {
			if route.Protocol == "kernel" && route.Gateway == "" && len(route.Nexthops) == 0 {
				continue
			}
			if route.Dev != "" {
				result[route.Dev] = true
			}
			for _, hop := range route.Nexthops {
				if hop.Dev != "" {
					result[hop.Dev] = true
				}
			}
		}
	}
	return result, nil
}

func (r *LinuxDriver) networkNamespace(name string) (transportipsec.NetNSSpec, bool) {
	if spec, ok := r.networkNamespaces[name]; ok {
		return spec.Normalized(), true
	}
	for _, spec := range r.networkNamespaces {
		normalized := spec.Normalized()
		target := NetNSTarget(normalized)
		if target == name {
			return normalized, true
		}
	}
	return transportipsec.NetNSSpec{}, false
}

func kernelRouteCommand(spec transportipsec.NetNSSpec, family string, options ...string) (string, []string, error) {
	familyFlag := "-4"
	if family == "ipv6" {
		familyFlag = "-6"
	} else if family != "ipv4" {
		return "", nil, fmt.Errorf("unsupported address family %q", family)
	}
	spec = spec.Normalized()
	routeArgs := append(append([]string{familyFlag}, options...), "route", "show")
	switch spec.Kind {
	case transportipsec.NetNSHost:
		return "ip", routeArgs, nil
	case transportipsec.NetNSName:
		return "ip", append([]string{"netns", "exec", spec.Name, "ip"}, routeArgs...), nil
	case transportipsec.NetNSPath:
		return "nsenter", append([]string{"--net=" + spec.Path, "ip"}, routeArgs...), nil
	default:
		return "", nil, fmt.Errorf("unsupported netns kind %q", spec.Kind)
	}
}

func namespaceLabel(spec transportipsec.NetNSSpec) string {
	spec = spec.Normalized()
	switch spec.Kind {
	case transportipsec.NetNSHost:
		return "host"
	case transportipsec.NetNSName:
		return "name:" + spec.Name
	case transportipsec.NetNSPath:
		return "path:" + spec.Path
	default:
		return spec.Kind
	}
}

func (r *LinuxDriver) birdProcessManager(netns string) bird.ProcessManager {
	if r == nil {
		return nil
	}
	r.birdMu.Lock()
	defer r.birdMu.Unlock()
	if r.birdProcess != nil {
		return r.birdProcess
	}
	if manager := r.birdProcesses[netns]; manager != nil {
		return manager
	}
	if r.birdProcesses == nil {
		r.birdProcesses = make(map[string]bird.ProcessManager)
	}
	manager := bird.NewExecProcessManager("")
	r.birdProcesses[netns] = manager
	return manager
}

func (r *LinuxDriver) birdClient(socketPath string, routeTables []string) BirdClient {
	if r != nil && r.birdClientFactory != nil {
		return r.birdClientFactory(socketPath, 10*time.Second)
	}
	return bird.NewClientWithRouteTables(socketPath, 10*time.Second, routeTables)
}

func upstreamSourceByFamily(prefixes []netip.Prefix) map[bool]netip.Addr {
	out := make(map[bool]netip.Addr, 2)
	for _, prefix := range prefixes {
		is4 := prefix.Addr().Is4()
		if _, ok := out[is4]; !ok {
			out[is4] = prefix.Addr()
		}
	}
	return out
}

func upstreamNextHopByFamily(ipv4LL, ipv6LL string) (map[bool]netip.Addr, error) {
	out := make(map[bool]netip.Addr, 2)
	if ipv4LL != "" {
		prefix, err := netip.ParsePrefix(ipv4LL)
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("invalid mesh ipv4_ll %q", ipv4LL)
		}
		out[true] = prefix.Addr()
	}
	if ipv6LL != "" {
		prefix, err := netip.ParsePrefix(ipv6LL)
		if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid mesh ipv6_ll %q", ipv6LL)
		}
		out[false] = prefix.Addr()
	}
	return out, nil
}

func prefixLess(left, right netip.Prefix) bool {
	if left.Addr().Less(right.Addr()) {
		return true
	}
	if right.Addr().Less(left.Addr()) {
		return false
	}
	return left.Bits() < right.Bits()
}
