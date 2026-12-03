package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	photonlinux "github.com/HiggsNet/photon/internal/photonlinux"
	"github.com/HiggsNet/photon/pkg/core/gossip"
	corehost "github.com/HiggsNet/photon/pkg/core/host"
	corestate "github.com/HiggsNet/photon/pkg/core/state"
)

// refreshGossipDiscovery updates the transport address book through the common Driver.
func (d *Daemon) refreshGossipDiscovery() {
	if d.State == nil || d.gossipDriver == nil || d.gossipDriver.Transport() == nil {
		return
	}
	if err := d.gossipDriver.RefreshGossipDiscovery(d.now(), d.gossipDriver.Transport()); err != nil {
		d.logWarn("endpoint", "discovery_refresh_failed", map[string]any{"error": err})
	}
}

func gossipDriverConfig(app *appConfig, verified *corestate.VerifiedState, logger *appLogger) corehost.GossipDriverConfig {
	if app == nil {
		return corehost.GossipDriverConfig{}
	}
	return corehost.GossipDriverConfig{
		PeerID:           configuredPeerID(app, verified),
		MaxDatagramBytes: app.MaxMessageBytes,
		Limits:           syncLimits(app),
		Log:              logger,
		Discovery: corehost.GossipDiscoveryConfig{
			Bootstrap:      configuredKnownPeers(app),
			BootstrapPeers: bootstrapPeerIDs(app.Bootstrap),
			SourceOrder:    append([]string(nil), app.EndpointSourceOrder...),
		},
	}
}

// startObjectPullServer binds the platform listener and gives its lifecycle to
// GossipDriver.
func startObjectPullServer(ctx context.Context, d *Daemon) error {
	if d == nil || d.gossipDriver == nil || d.gossipDriver.Transport() == nil {
		return errors.New("object-pull server runtime is not configured")
	}
	udp := d.gossipDriver.Transport().LocalAddr()
	if udp == nil {
		return errors.New("object-pull local address is not configured")
	}
	// TCP object pull shares the gossip UDP address and numeric port.
	addr := (&net.TCPAddr{IP: udp.IP, Port: udp.Port, Zone: udp.Zone}).String()
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	dialer := net.Dialer{Timeout: photonlinux.DefaultGossipObjectPullDialTimeout, KeepAlive: 30 * time.Second}
	if err := d.gossipDriver.StartPersistentObjectPull(ctx, func(ctx context.Context, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", addr)
	}, d.objectPullExecutor); err != nil {
		_ = listener.Close()
		return err
	}
	if err := d.gossipDriver.StartGossipObjectPullServer(ctx, listener, 0, 0); err != nil {
		_ = listener.Close()
		return err
	}
	d.logInfo("object_pull", "serve_started", map[string]any{"addr": listener.Addr()})
	return nil
}

func (d *Daemon) handleSyncTimerEvent(ctx context.Context, force bool) error {
	changed, err := d.gossipDriver.SyncGossipPeers(ctx, d.now(), force)
	if changed {
		d.refreshGossipDiscovery()
		d.notifyStateChanged(reconcileAll)
	}
	return err
}

func (d *Daemon) handleGossipDriverEvent(ctx context.Context, hostEvent corehost.Event) (bool, error) {
	now := d.now()
	changed, err := d.gossipDriver.HandleGossipHostEvent(ctx, hostEvent, now)
	if changed {
		d.refreshGossipDiscovery()
		d.notifyStateChanged(reconcileAll)
	}
	return changed, err
}

func (d *Daemon) openGossipTransport() (*gossip.Transport, error) {
	if d.Config == nil || d.gossipDriver == nil {
		return nil, errors.New("gossip configuration is not initialized")
	}
	config := d.gossipDriver.GossipConfig()
	listenAddr := d.Config.ListenAddr
	if listenAddr == "" {
		listenAddr = fmt.Sprintf(":%d", gossip.DefaultPort)
	}
	datagram, err := photonlinux.ListenGossipDatagram(listenAddr)
	if err != nil {
		return nil, err
	}
	transport, err := gossip.NewTransport(gossipTransportConfig(config, d.Config, d.now), datagram)
	if err != nil {
		_ = datagram.Close()
		return nil, err
	}
	if err := d.gossipDriver.BindGossipTransport(transport); err != nil {
		_ = datagram.Close()
		return nil, err
	}
	return transport, nil
}

func gossipTransportConfig(config corehost.GossipDriverConfig, loggerConfig *appConfig, clock func() time.Time) gossip.Config {
	return gossip.Config{
		PeerID:          config.PeerID,
		KnownPeers:      config.Discovery.Bootstrap,
		MaxMessageBytes: config.MaxDatagramBytes,
		Replay:          gossip.NewReplayWindow(0),
		Quotas:          gossip.NewPeerQuotas(gossip.QuotaConfig{}),
		Clock:           clock,
		Log:             syncDebugLogger(loggerConfig),
	}
}

func syncLimits(config *appConfig) corestate.SyncLimits {
	limits := corestate.DefaultSyncLimits()
	if config == nil {
		return limits
	}
	if config.MaxSyncRecords > 0 {
		limits.MaxRecords = config.MaxSyncRecords
	}
	return limits
}
