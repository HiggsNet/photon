package photonlinux

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/HiggsNet/photon/pkg/firewall"
	"github.com/HiggsNet/photon/pkg/health"
	"github.com/HiggsNet/photon/pkg/routing/bird"
	transportipsec "github.com/HiggsNet/photon/pkg/transport/ipsec"
)

// LinuxDriver owns the Linux platform dependencies used by Photon. It is the
// Linux composition boundary: platform-neutral code must not depend on netns,
// XFRM, VICI, BIRD, nftables, or other Linux implementation details.
//
// Additional Linux subsystems should share this driver when they need common
// execution context such as a network namespace. They should not cause a
// matching set of speculative common controller interfaces to be introduced.
type LinuxDriver struct {
	ipsecDriver       transportipsec.IPsecDriver
	xfrmDriver        transportipsec.XFRMDriver
	firewallDriver    firewall.FirewallDriver
	networkNamespaces map[string]transportipsec.NetNSSpec
	vethManager       bird.VethManager
	upstreamRoutes    UpstreamRouteManager
	birdProcess       bird.ProcessManager
	birdProcesses     map[string]bird.ProcessManager
	birdClientFactory func(string, time.Duration) BirdClient
	birdMu            sync.Mutex
	healthProber      health.Prober
	healthFallbackMu  sync.Mutex
	healthFallback    map[string]healthFallbackLogState
	kernelRouteRunner func(context.Context, string, ...string) ([]byte, error)
	close             func() error
	logger            Logger
	closeOnce         sync.Once
	closeErr          error
}

type Logger interface {
	Debug(component, event string, fields map[string]any)
	Warn(component, event string, fields map[string]any)
}

type LinuxDriverOptions struct {
	IPsecDriver       transportipsec.IPsecDriver
	XFRMDriver        transportipsec.XFRMDriver
	FirewallDriver    firewall.FirewallDriver
	NetworkNamespaces map[string]transportipsec.NetNSSpec
	VethManager       bird.VethManager
	UpstreamRoutes    UpstreamRouteManager
	BirdProcess       bird.ProcessManager
	BirdProcesses     map[string]bird.ProcessManager
	BirdClientFactory func(string, time.Duration) BirdClient
	HealthProber      health.Prober
	KernelRouteRunner func(context.Context, string, ...string) ([]byte, error)
	Close             func() error
	Logger            Logger
}

func NewLinuxDriver(options LinuxDriverOptions) (*LinuxDriver, error) {
	if options.IPsecDriver == nil {
		return nil, errors.New("ipsec driver is required")
	}
	if options.XFRMDriver == nil {
		return nil, errors.New("xfrm driver is required")
	}
	vethManager := options.VethManager
	if vethManager == nil {
		vethManager = bird.NewExecVethManager()
	}
	upstreamRoutes := options.UpstreamRoutes
	if upstreamRoutes == nil {
		upstreamRoutes = newUpstreamRouteManager()
	}
	driver := &LinuxDriver{
		ipsecDriver:       options.IPsecDriver,
		xfrmDriver:        options.XFRMDriver,
		firewallDriver:    options.FirewallDriver,
		networkNamespaces: cloneNetworkNamespaces(options.NetworkNamespaces),
		vethManager:       vethManager,
		upstreamRoutes:    upstreamRoutes,
		birdProcess:       options.BirdProcess,
		birdProcesses:     cloneBirdProcesses(options.BirdProcesses),
		birdClientFactory: options.BirdClientFactory,
		healthProber:      options.HealthProber,
		kernelRouteRunner: options.KernelRouteRunner,
		close:             options.Close,
		logger:            options.Logger,
	}
	driver.initializeHealthProber()
	return driver, nil
}

func cloneBirdProcesses(source map[string]bird.ProcessManager) map[string]bird.ProcessManager {
	if len(source) == 0 {
		return nil
	}
	cloned := make(map[string]bird.ProcessManager, len(source))
	for netns, manager := range source {
		cloned[netns] = manager
	}
	return cloned
}

func cloneNetworkNamespaces(source map[string]transportipsec.NetNSSpec) map[string]transportipsec.NetNSSpec {
	if len(source) == 0 {
		return nil
	}
	cloned := make(map[string]transportipsec.NetNSSpec, len(source))
	for alias, spec := range source {
		cloned[alias] = spec
	}
	return cloned
}

func (r *LinuxDriver) ListIPsecSAs(ctx context.Context) ([]transportipsec.SAState, error) {
	return r.ipsecDriver.ListSAs(ctx)
}

func (r *LinuxDriver) ListIPsecConnections(ctx context.Context) ([]transportipsec.ConnectionState, error) {
	return r.ipsecDriver.ListConnections(ctx)
}

// ApplyIPsecAction applies the transport action before assigning diagnostic addresses.
// A failure in either step is returned as the result of the same action.
func (r *LinuxDriver) ApplyIPsecAction(ctx context.Context, action transportipsec.ReconcileAction, netns transportipsec.NetNSSpec, diagnosticPrefixes []netip.Prefix) (transportipsec.ApplyPlan, error) {
	plan, err := transportipsec.ApplyReconcileAction(ctx, r.ipsecDriver, r.xfrmDriver, action, netns)
	if err != nil || action.Spec == nil {
		return plan, err
	}
	switch action.Action {
	case transportipsec.ReconcileActionCreate, transportipsec.ReconcileActionUpdate, transportipsec.ReconcileActionRepair, transportipsec.ReconcileActionPrepareStandby, transportipsec.ReconcileActionPrepareRotate:
		err = r.assignDiagnosticAddresses(ctx, *action.Spec, diagnosticPrefixes, nil)
	}
	return plan, err
}

// RetireIPsecRuntime is called only after routing has withdrawn the interface.
func (r *LinuxDriver) RetireIPsecRuntime(ctx context.Context, spec transportipsec.TransportLinkSpec, netns transportipsec.NetNSSpec) error {
	// Close the listener for this connection before terminating its SAs so
	// parallel inbound negotiation cannot recreate the retiring runtime.
	if err := r.ipsecDriver.UnloadConnection(ctx, spec.TransportID); err != nil {
		return fmt.Errorf("unload connection: %w", err)
	}
	if err := r.ipsecDriver.TerminateSA(ctx, spec.TransportID); err != nil {
		return fmt.Errorf("terminate sa: %w", err)
	}
	if driver, ok := r.xfrmDriver.(interface {
		DeleteOwnedInterface(context.Context, transportipsec.NetNSSpec, string, uint32) error
	}); ok {
		return driver.DeleteOwnedInterface(ctx, netns, spec.InterfaceName, spec.XFRMIfID)
	}
	return r.xfrmDriver.DeleteInterface(ctx, spec.InterfaceName)
}

type ipsecLifecycleSubscriber interface {
	SubscribeLifecycleEvents(context.Context) (<-chan transportipsec.VICIEvent, func(), error)
}

func (r *LinuxDriver) SubscribeIPsecLifecycle(ctx context.Context) (<-chan transportipsec.VICIEvent, func(), bool, error) {
	subscriber, ok := r.ipsecDriver.(ipsecLifecycleSubscriber)
	if !ok || subscriber == nil {
		return nil, nil, false, nil
	}
	events, stop, err := subscriber.SubscribeLifecycleEvents(ctx)
	return events, stop, true, err
}

// Close stops IPsec background work before releasing the other capabilities.
// Options.Close releases shared connections after their background users exit.
func (r *LinuxDriver) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		if closer, ok := r.xfrmDriver.(interface {
			CheckAvailable() error
			Close() error
		}); ok {
			r.closeErr = closer.Close()
		}
		if closer, ok := r.ipsecDriver.(interface{ Close() error }); ok {
			r.closeErr = errors.Join(r.closeErr, closer.Close())
		}
		if closer, ok := r.healthProber.(interface{ Close() }); ok {
			closer.Close()
		}
		if r.close != nil {
			r.closeErr = errors.Join(r.closeErr, r.close())
		}
	})
	return r.closeErr
}

func (r *LinuxDriver) checkXFRMAvailable() error {
	if driver, ok := r.xfrmDriver.(interface{ CheckAvailable() error }); ok {
		return driver.CheckAvailable()
	}
	return nil
}

// NewDaemonDriver assembles the long-lived platform dependencies for a daemon.
func NewDaemonDriver(config IPsecConfig, networkNamespaces map[string]transportipsec.NetNSSpec, logger Logger) (*LinuxDriver, error) {
	var logConfig func(event string, fields map[string]any)
	if logger != nil {
		logConfig = func(event string, fields map[string]any) {
			logger.Debug("ipsec", event, fields)
		}
	}
	driverName := config.Driver
	if driverName == "" {
		driverName = IPsecDriverStrongSwan
	}
	switch driverName {
	case IPsecDriverDryRun, IPsecDriverStrongSwan:
	default:
		return nil, fmt.Errorf("unsupported ipsec driver %q", driverName)
	}
	if driverName == IPsecDriverDryRun || len(config.LinkGroups) == 0 {
		dryRun := &transportipsec.DryRunDriver{}
		return NewLinuxDriver(LinuxDriverOptions{
			IPsecDriver: dryRun, XFRMDriver: dryRun,
			NetworkNamespaces: networkNamespaces, Logger: logger,
		})
	}
	client, err := transportipsec.NewReconnectingGoviciClient(config.VICISocket)
	if err != nil {
		return nil, fmt.Errorf("initialize strongswan vici client: %w", err)
	}
	initiateClientFactory := func(ctx context.Context) (transportipsec.VICIClient, func() error, error) {
		client, err := transportipsec.NewGoviciClient(ctx, config.VICISocket)
		if err != nil {
			return nil, nil, err
		}
		return client, client.Close, nil
	}
	return NewLinuxDriver(LinuxDriverOptions{
		IPsecDriver: &transportipsec.StrongSwanDriver{
			VICI:                  client,
			LogConfig:             logConfig,
			InitiateAsync:         true,
			InitiateClientFactory: initiateClientFactory,
		},
		XFRMDriver:        transportipsec.NewSystemXFRMDriver(config.DefaultNetNS),
		NetworkNamespaces: networkNamespaces,
		Close:             client.Close,
		Logger:            logger,
	})
}
