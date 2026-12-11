package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/HiggsNet/photon/internal/inspect"
	photonlinux "github.com/HiggsNet/photon/internal/photonlinux"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
	"github.com/HiggsNet/photon/pkg/routing"
	"github.com/HiggsNet/photon/pkg/routing/bird"
	"github.com/HiggsNet/photon/pkg/transport/ipsec"
)

const (
	defaultRoutingReconcileInterval = 30 * time.Second
	birdHealthObservationTimeout    = 2 * time.Second
	birdInstanceStatePending        = "pending"
	birdInstanceStateRunning        = "running"
	birdInstanceStateDegraded       = "degraded"
	birdInstanceStateError          = "error"
	maxRoutingCrashBackoff          = time.Minute
)

func (d *Daemon) reconcileRouting(ctx context.Context) error {
	if d.Config == nil {
		return nil
	}
	common := func() corestate.View {
		defer d.gossipDriver.LogSlowOperation("routing", "routing_state_read", time.Now(), d.gossipDriver.PendingEventCount())
		return d.State.Common.ReadView()
	}()
	if common.State == nil {
		return nil
	}
	links, ipsecReconcile := d.linuxObservation.ipsecSnapshot()
	verified := common.State
	routingObserved := d.linuxObservation.routingSnapshot()
	config := d.Config
	routingInstances := config.Routing.EnabledInstances()
	if len(routingInstances) == 0 {
		d.linuxObservation.replaceRouting(nil)
		return nil
	}
	if verified.ManagedZone.IsRoot() || !verified.ManagedZone.Valid() {
		d.linuxObservation.replaceRouting(nil)
		return nil
	}
	birdInstances := make(map[string]*bird.InstanceObservation, len(routingInstances))
	if routingObserved != nil {
		for _, configured := range routingInstances {
			if previous := routingObserved.Instances[configured.Bird.NetNSName]; previous != nil {
				birdInstances[configured.Bird.NetNSName] = previous
			}
		}
	}
	forceReload := d.routingForceReload
	d.routingForceReload = false

	now := d.now()
	summary := &routingObservation{Instances: birdInstances, LastRunUnix: now.Unix()}

	ars, err := func() (*routing.AuthorizedRouteSet, error) {
		defer d.gossipDriver.LogSlowOperation("routing", "routing_authorized_routes", time.Now(), d.gossipDriver.PendingEventCount())
		return routing.BuildAuthorizedRouteSet(verified.Network, now)
	}()
	if err != nil {
		summary.LastFailure = err
		d.linuxObservation.replaceRouting(summary)
		return fmt.Errorf("build authorized route set: %w", err)
	}

	var firstErr error
	autoAnnounceChanged, autoAnnounceErr := d.autoAnnounceAssignedIPsResult(verified, ars)
	if autoAnnounceErr != nil {
		firstErr = autoAnnounceErr
	}

	// Auto-announce changes verified Network through its own common-state
	// transaction. Refresh the common view only in that uncommon case.
	if autoAnnounceChanged {
		common = func() corestate.View {
			defer d.gossipDriver.LogSlowOperation("routing", "routing_state_read", time.Now(), d.gossipDriver.PendingEventCount())
			return d.State.Common.ReadView()
		}()
		if common.State == nil {
			return firstErr
		}
		verified = common.State
		ars, err = func() (*routing.AuthorizedRouteSet, error) {
			defer d.gossipDriver.LogSlowOperation("routing", "routing_authorized_routes", time.Now(), d.gossipDriver.PendingEventCount())
			return routing.BuildAuthorizedRouteSet(verified.Network, now)
		}()
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("rebuild authorized route set after auto-announce: %w", err)
		}
	}

	for _, inst := range routingInstances {
		if err := d.reconcileRoutingForInstance(ctx, verified, birdInstances, links, ipsecReconcile, inst, ars, config, now, forceReload); err != nil {
			d.markRetirementRoutingReady(inst.Bird.NetNSName, false)
			if firstErr == nil {
				firstErr = err
			}
		}
	}

	if firstErr != nil {
		summary.LastFailure = firstErr
	}

	d.linuxObservation.replaceRouting(summary)
	return firstErr
}

func (d *Daemon) reconcileRoutingForInstance(ctx context.Context, verified *corestate.VerifiedState, birdInstances map[string]*bird.InstanceObservation, links map[string]ipsec.LinkInstance, reconcile *ipsecObservationSummary, inst photonlinux.RoutingInstance, ars *routing.AuthorizedRouteSet, config *appConfig, now time.Time, forceReload bool) error {
	// Keep the single-instance entry point safe for dirty flushes, explicit
	// reloads, tests, and future callers that do not pass the filtered list.
	// Disabling an instance stops reconciliation; it intentionally does not
	// tear down resources created while the instance was enabled.
	if !inst.Enabled || inst.Bird.Mode == ipsec.RoutingModeDisabled {
		return nil
	}

	netnsName := inst.Bird.NetNSName
	instState := birdInstances[netnsName]
	if instState == nil {
		instState = &bird.InstanceObservation{NetNSName: netnsName}
		birdInstances[netnsName] = instState
	}

	routerIDLabel := inst.RouterIDLabel
	if routerIDLabel == "" {
		routerIDLabel = inst.Bird.NetNSName
	}
	routerID := bird.StableRouterID(verified.ManagedZone, rootTrustHash(verified.Network), routerIDLabel)
	instState.RouterID = routerID

	spec := photonlinux.BuildBirdInstanceSpec(inst, routerID, config.IPsec.LinkGroups, ars, verified.ManagedZone)
	instState.Overlays = spec.Overlays
	spec.InterfacePolicies = inst.BirdInterfacePolicies(links, buildLinkOutputs(links, reconcile), spec)
	spec.ExcludedInterfaces = d.retiringIPsecInterfaces(netnsName, true)
	instState.ConfigPath = spec.ConfigPath
	instState.ControlSocket = spec.ControlSocketPath
	instState.PIDFile = spec.PIDFilePath
	instState.Owner = inst.BirdOwner()
	spec.Owner = instState.Owner

	// Ensure veth pair for upstream if configured and create_veth is true.
	if inst.Upstream != nil && inst.Upstream.Enabled && inst.Upstream.CreateVeth {
		vspec := inst.Upstream.Veth
		vspec.MeshNetns = netnsName
		vspec.CreateMeshNetns = spec.NetNS.Kind == ipsec.NetNSName && spec.NetNS.Create
		if err := func() error {
			d.linuxObservation.setOperationPhase("veth")
			defer d.gossipDriver.LogSlowOperation("routing", "routing_veth", time.Now(), d.gossipDriver.PendingEventCount())
			return d.linuxDriver.EnsureRoutingVeth(ctx, vspec)
		}(); err != nil {
			instState.State = birdInstanceStateError
			instState.LastFailure = fmt.Errorf("ensure veth: %w", err)
			return fmt.Errorf("ensure upstream veth for netns %q: %w", netnsName, err)
		}
	}
	if inst.Upstream != nil && inst.Upstream.Enabled {
		var routePrefixes []netip.Prefix
		if inst.Upstream.Mode == photonlinux.UpstreamModeStatic {
			routePrefixes = photonlinux.ExternalUpstreamRoutePrefixes(ars, verified.ManagedZone)
		}
		var sourcePrefixes []netip.Prefix
		if inst.Upstream.InstallSourceAddresses {
			sourcePrefixes = photonlinux.ExternalUpstreamSourcePrefixes(ars, verified.ManagedZone)
		}
		rspec := photonlinux.UpstreamRouteSpec{
			NetNS:          inst.Upstream.Veth.PeerNetns,
			Interface:      inst.Upstream.Veth.PeerInterface,
			Prefixes:       routePrefixes,
			SourcePrefixes: sourcePrefixes,
			MeshIPv4LL:     inst.Upstream.Veth.MeshIPv4LL,
			MeshIPv6LL:     inst.Upstream.Veth.MeshIPv6LL,
		}
		if err := func() error {
			d.linuxObservation.setOperationPhase("upstream")
			defer d.gossipDriver.LogSlowOperation("routing", "routing_upstream", time.Now(), d.gossipDriver.PendingEventCount())
			return d.linuxDriver.EnsureUpstreamRoutes(ctx, rspec)
		}(); err != nil {
			instState.State = birdInstanceStateError
			instState.LastFailure = fmt.Errorf("ensure upstream routes: %w", err)
			return fmt.Errorf("ensure upstream routes for netns %q: %w", netnsName, err)
		}
	}

	importSet := routing.AuthorizedPrefixes(ars, nil)
	// Phase 6.3.4: BIRD export set must use the same forwarding policy as the
	// firewall. A non-transit node only exports its own local assigned prefixes;
	// a transit node exports authorized prefixes filtered by the forwarding
	// policy allow/deny lists. Both BIRD and firewall consume the same policy
	// so they never disagree on which transit paths are allowed.
	exportSet := photonlinux.BuildRoutingExportSet(ars, verified.ManagedZone, config.Netns.ForwardingPolicy(netnsName))

	configBytes, err := bird.DefaultConfigGenerator{}.Generate(spec, importSet, exportSet)
	if err != nil {
		instState.State = birdInstanceStateError
		instState.LastFailure = err
		return fmt.Errorf("generate bird config for netns %q: %w", netnsName, err)
	}

	configHash := fmt.Sprintf("%x", sha256.Sum256(configBytes))
	configChanged := forceReload || instState.LastConfigHash == "" || instState.LastConfigHash != configHash

	mode := inst.Bird.Mode
	if mode == "" {
		mode = bird.BirdModeManaged
	}

	switch mode {
	case bird.BirdModeManaged:
		running, exit := d.linuxDriver.BirdProcessStatus(ctx, netnsName)
		if exit != nil {
			instState.LastExit = formatBirdProcessExit(exit)
			instState.FailureCount++
			instState.BackoffUntilUnix = now.Add(routingCrashBackoff(instState.FailureCount)).Unix()
			instState.State = birdInstanceStateDegraded
			instState.LastFailure = fmt.Errorf("bird process exited: %s", instState.LastExit)
			running = false
		}
		if !running && instState.BackoffUntilUnix > now.Unix() {
			instState.State = birdInstanceStateDegraded
			instState.LastFailure = fmt.Errorf("bird restart backoff active until %s", time.Unix(instState.BackoffUntilUnix, 0).Format(time.RFC3339))
			return nil
		}
		optionsOmitted := instState.BabelOptionsOmitted
		if configChanged || !running {
			// Keep a failed forced reload pending even if its contents matched
			// the last successful configuration.
			instState.LastConfigHash = ""
			omitBabelOptions := running && !forceReload && instState.BabelOptionsOmitted
			var err error
			optionsOmitted, err = func() (bool, error) {
				d.linuxObservation.setOperationPhase("bird_write")
				defer d.gossipDriver.LogSlowOperation("routing", "routing_bird_write", time.Now(), d.gossipDriver.PendingEventCount())
				return d.writeManagedBirdConfig(ctx, spec, configBytes, importSet, exportSet, omitBabelOptions)
			}()
			if err != nil {
				instState.State = birdInstanceStateError
				if running {
					instState.State = birdInstanceStateDegraded
				}
				instState.LastFailure = err
				return fmt.Errorf("prepare bird config for netns %q: %w", netnsName, err)
			}
		}
		if !running {
			if err := func() error {
				d.linuxObservation.setOperationPhase("bird_start")
				defer d.gossipDriver.LogSlowOperation("routing", "routing_bird_start", time.Now(), d.gossipDriver.PendingEventCount())
				return d.linuxDriver.StartBird(ctx, spec)
			}(); err != nil {
				instState.State = birdInstanceStateError
				instState.LastFailure = err
				return fmt.Errorf("start bird for netns %q: %w", netnsName, err)
			} else {
				instState.State = birdInstanceStateRunning
				instState.FailureCount = 0
				instState.BackoffUntilUnix = 0
				instState.LastExit = ""
			}
		} else if configChanged {
			if err := func() error {
				d.linuxObservation.setOperationPhase("bird_configure")
				defer d.gossipDriver.LogSlowOperation("routing", "routing_bird_configure", time.Now(), d.gossipDriver.PendingEventCount())
				return d.linuxDriver.ConfigureBird(ctx, spec.ControlSocketPath, spec.ConfigPath)
			}(); err != nil {
				instState.State = birdInstanceStateDegraded
				instState.LastFailure = err
				return fmt.Errorf("configure bird for netns %q: %w", netnsName, err)
			} else {
				instState.State = birdInstanceStateRunning
			}
		} else {
			// The process can become healthy again without a config change (for
			// example after a daemon restart adopts an already-running BIRD).
			// Do not retain an expired crash-backoff state in that case.
			instState.State = birdInstanceStateRunning
			instState.FailureCount = 0
			instState.BackoffUntilUnix = 0
			instState.LastExit = ""
		}
		instState.BabelOptionsOmitted = optionsOmitted
		d.observeBirdForHealth(ctx, links, reconcile, netnsName, instState.Overlays, spec.ControlSocketPath)

	case bird.BirdModeExternal:
		observed, err := d.linuxDriver.ObserveBird(ctx, spec.ControlSocketPath, bird.InternalRouteTableNames(netnsName)...)
		if err != nil {
			instState.State = birdInstanceStateError
			instState.LastFailure = err
			d.recordBirdHealthObservationForLinks(links, reconcile, netnsName, instState.Overlays, &bird.BirdObservation{})
			return fmt.Errorf("bird status for netns %q: %w", netnsName, err)
		} else {
			instState.State = birdInstanceStateRunning
			d.recordBirdHealthObservationForLinks(links, reconcile, netnsName, instState.Overlays, observed)
		}
	}

	instState.LastConfigHash = configHash
	if instState.State == "" {
		instState.State = birdInstanceStatePending
	}
	if instState.State == birdInstanceStateRunning {
		instState.LastFailure = nil
		d.markRetirementRoutingReady(netnsName, true)
	}
	return nil
}

func (d *Daemon) writeManagedBirdConfig(ctx context.Context, spec bird.BirdInstanceSpec, config []byte, importSet, exportSet []netip.Prefix, omitBabelOptions bool) (bool, error) {
	if spec.BabelETXLossScale == nil && spec.BabelHysteresisMargin == nil {
		return false, d.linuxDriver.WriteBirdConfig(ctx, spec, config)
	}

	var checkErr error
	if !omitBabelOptions {
		checkErr = d.linuxDriver.WriteBirdConfig(ctx, spec, config)
		if !errors.Is(checkErr, photonlinux.ErrBirdConfigCheck) {
			return false, checkErr
		}
	}

	spec.BabelETXLossScale = nil
	spec.BabelHysteresisMargin = nil
	fallback, err := (bird.DefaultConfigGenerator{}).Generate(spec, importSet, exportSet)
	if err != nil {
		return false, errors.Join(checkErr, fmt.Errorf("generate BIRD config without patch options: %w", err))
	}
	if err := d.linuxDriver.WriteBirdConfig(ctx, spec, fallback); err != nil {
		return false, errors.Join(checkErr, fmt.Errorf("prepare BIRD config without patch options: %w", err))
	}
	if checkErr != nil {
		d.Log.Warn("routing", "bird_patch_options_omitted", map[string]any{
			"netns": spec.NetNSName,
			"error": checkErr.Error(),
		})
	}
	return true, nil
}

func (d *Daemon) observeBirdForHealth(ctx context.Context, instances map[string]ipsec.LinkInstance, reconcile *ipsecObservationSummary, netnsName string, overlays []string, socketPath string) {
	d.linuxObservation.setOperationPhase("bird_observe")
	defer d.gossipDriver.LogSlowOperation("routing", "routing_bird_observe", time.Now(), d.gossipDriver.PendingEventCount())
	if d.health == nil || d.health.Manager == nil || socketPath == "" {
		return
	}
	observeCtx, cancel := context.WithTimeout(ctx, birdHealthObservationTimeout)
	defer cancel()
	observed, err := d.linuxDriver.ObserveBird(observeCtx, socketPath, bird.InternalRouteTableNames(netnsName)...)
	if err != nil {
		d.recordBirdHealthObservationForLinks(instances, reconcile, netnsName, overlays, &bird.BirdObservation{})
		return
	}
	d.recordBirdHealthObservationForLinks(instances, reconcile, netnsName, overlays, observed)
}

func (d *Daemon) recordBirdHealthObservationForLinks(instances map[string]ipsec.LinkInstance, reconcile *ipsecObservationSummary, netnsName string, overlays []string, observed *bird.BirdObservation) {
	if d.health == nil || d.health.Manager == nil || observed == nil {
		return
	}
	retiringInterfaces := make(map[string]string)
	for _, inst := range instances {
		if inst.StagedInterfaceName != "" {
			retiringInterfaces[inst.StagedInterfaceName] = inst.InterfaceName
		}
	}
	if len(retiringInterfaces) == 0 {
		return
	}
	selectedInterfaces := make(map[string]bool)
	for _, route := range observed.Routes {
		if route.Selected && route.Iface != "" && route.Metric < bird.BabelInfinity {
			selectedInterfaces[route.Iface] = true
		}
	}
	for _, link := range buildLinkOutputs(instances, reconcile) {
		if link.RuntimeRole != "staged" || link.InterfaceName == "" || !photonlinux.LinkOutputBelongsToBirdInstance(link, netnsName, overlays) {
			continue
		}
		instanceID := strings.TrimSuffix(link.ID, "#staged")
		obs := photonlinux.BirdObservationForInterface(instanceID, healthProbeID(instanceID, "staged"), link.InterfaceName, observed)
		obs.OldRouteSelected = selectedInterfaces[retiringInterfaces[link.InterfaceName]]
		d.health.SetBabelObservation(obs)
	}
}

func (d *Daemon) stopManagedBirdInstances(ctx context.Context, force bool) error {
	if d.Config == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var firstErr error
	for _, inst := range d.Config.Routing.Instances {
		if !inst.Enabled || inst.Bird.Mode == ipsec.RoutingModeDisabled || inst.Bird.Mode == ipsec.RoutingModeExternal {
			continue
		}
		if !force && inst.ShutdownPolicy != photonlinux.RoutingShutdownPolicyStop {
			continue
		}
		spec := inst.Bird
		if spec.Mode == "" {
			spec.Mode = bird.BirdModeManaged
		}
		spec.Owner = inst.BirdOwner()
		if err := d.linuxDriver.StopBird(ctx, spec); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("stop bird for netns %q: %w", inst.Bird.NetNSName, err)
		}
	}
	return firstErr
}

func (d *Daemon) birdDumpForControl(ctx context.Context, netnsName string, view bird.DebugView) (*inspect.BirdDumpResponse, error) {
	response := &inspect.BirdDumpResponse{Instances: map[string]inspect.BirdDumpInstance{}}
	if d.Config == nil {
		return response, nil
	}
	commands, err := bird.DebugCommands(view)
	if err != nil {
		return nil, err
	}
	links, reconcile := d.linuxObservation.ipsecSnapshot()
	linkOutputs := buildLinkOutputs(links, reconcile)
	for _, inst := range d.Config.Routing.Instances {
		if !inst.Enabled || inst.Bird.Mode == ipsec.RoutingModeDisabled {
			continue
		}
		if netnsName != "" && inst.Bird.NetNSName != netnsName && inst.ID != netnsName {
			continue
		}
		item := inspect.BirdDumpInstance{
			NetNS:         inst.Bird.NetNSName,
			InstanceID:    inst.ID,
			ControlSocket: inst.Bird.ControlSocketPath,
			Raw:           map[string]string{},
		}
		if view == bird.DebugFilter {
			addBirdFilterDefinitions(&item, inst.Bird.ConfigPath)
		}
		if inst.Bird.ControlSocketPath == "" {
			item.Failure = inspect.BuildFailure(inspect.FailureCodeBirdQuery, errors.New("control socket is not configured"))
			response.Instances[inst.Bird.NetNSName] = item
			continue
		}
		for _, cmd := range commands {
			out, err := d.linuxDriver.RawBird(ctx, inst.Bird.ControlSocketPath, cmd)
			if err != nil {
				if item.Failure == nil {
					item.Failure = inspect.BuildFailure(inspect.FailureCodeBirdQuery, err)
				}
				item.Raw[cmd] = out
				continue
			}
			item.Raw[cmd] = out
		}
		inspect.EnrichBirdDumpInstance(&item, inspect.BuildBirdInterfaceContexts(linkOutputs, item.NetNS))
		response.Instances[inst.Bird.NetNSName] = item
	}
	return response, nil
}

func routingCrashBackoff(failureCount int) time.Duration {
	if failureCount < 1 {
		failureCount = 1
	}
	backoff := time.Duration(1<<min(failureCount-1, 6)) * time.Second
	if backoff > maxRoutingCrashBackoff {
		return maxRoutingCrashBackoff
	}
	return backoff
}

func formatBirdProcessExit(exit *bird.ProcessExit) string {
	if exit == nil {
		return ""
	}
	if exit.PID > 0 && exit.Failure != nil {
		return fmt.Sprintf("pid %d: %s", exit.PID, exit.Failure)
	}
	if exit.PID > 0 {
		return fmt.Sprintf("pid %d", exit.PID)
	}
	if exit.Failure != nil {
		return exit.Failure.Error()
	}
	return ""
}

func rootTrustHash(ns *zone.NetworkState) []byte {
	if ns == nil {
		return nil
	}
	if len(ns.GlobalRoot) > 0 {
		return ns.GlobalRoot
	}
	root := ns.Zones[zone.RootZone]
	if root != nil && root.Authority != nil && len(root.Authority.Keys) > 0 {
		return root.Authority.Keys[0].Key
	}
	return nil
}

// autoAnnounceAssignedIPsResult publishes or withdraws routes/announcements/*
// records for every IPAM assignment whose assigned_to equals this node's
// managed zone. It commits network record changes through the daemon state
// store so routing reconcile can run BIRD work from a refreshed committed
// snapshot. verified and ars belong to the same reconcile snapshot.
func (d *Daemon) autoAnnounceAssignedIPsResult(verified *corestate.VerifiedState, ars *routing.AuthorizedRouteSet) (bool, error) {
	if d.Config == nil || d.State == nil || verified == nil {
		return false, nil
	}
	announce, withdraw := routing.AutoAnnounceChanges(verified.Network, verified.ManagedZone, ars, d.Config.IPAM.AutoAnnounceAssignedIPs, d.Config.IPAM.Announce)
	if len(announce) == 0 && len(withdraw) == 0 {
		return false, nil
	}

	managedZone := verified.ManagedZone
	intents := make([]corestate.LocalIntent, 0, len(announce)+len(withdraw))
	for _, prefix := range announce {
		intents = append(intents, corestate.AnnounceRouteIntent{Zone: managedZone, Prefix: prefix.Masked().String(), Controller: routing.RouteControllerAuto})
	}
	for _, prefix := range withdraw {
		intents = append(intents, corestate.WithdrawRouteIntent{Zone: managedZone, Prefix: prefix.Masked().String(), Controller: routing.RouteControllerAuto})
	}
	result, err := d.State.Common.ApplyLocalIntents(context.Background(), intents, d.now())
	if err != nil {
		return false, err
	}
	if !result.Committed {
		return false, nil
	}
	for _, prefix := range announce {
		d.logInfo("routing", "auto_announce_assigned_ip", map[string]any{"zone": managedZone, "prefix": prefix.String()})
	}
	for _, prefix := range withdraw {
		d.logInfo("routing", "auto_withdraw_assigned_ip", map[string]any{"zone": managedZone, "prefix": prefix.String()})
	}
	d.notifyStateChanged(reconcileRoutes | reconcileFirewall)
	return true, nil
}

// routingNetnsProtocolIntent advertises namespaces for future Router-ID origin audits.
// Local Router-ID derivation uses configuration directly; origin enforcement is not implemented.
func (d *Daemon) routingNetnsProtocolIntent(verified *corestate.VerifiedState) (*corestate.PutProtocolRecordIntent, error) {
	if verified == nil || verified.Network == nil || d.Config == nil {
		return nil, nil
	}
	config := d.Config
	if verified.ManagedZone == zone.RootZone || !verified.ManagedZone.Valid() || len(verified.IdentityPrivateKey) == 0 {
		return nil, nil
	}
	if len(config.Routing.Instances) == 0 {
		return nil, nil
	}
	netnsNames := config.Routing.NetNSNames()
	if len(netnsNames) == 0 {
		return nil, nil
	}
	record := routing.RoutingNetnsRecord{Version: 1, Netns: netnsNames}
	value, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("marshal routing/netns record: %w", err)
	}
	if zs := verified.Network.Zones[verified.ManagedZone]; zs != nil {
		if current := zs.Records[routing.RecordKeyRoutingNetns]; current != nil && bytes.Equal(current.Value, value) {
			return nil, nil
		}
	}
	return &corestate.PutProtocolRecordIntent{
		Kind: corestate.ProtocolRecordRoutingNetns, Zone: verified.ManagedZone,
		Key: routing.RecordKeyRoutingNetns, Type: routing.RecordTypeRoutingNetns, Value: value,
	}, nil
}
