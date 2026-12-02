package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/HiggsNet/photon/pkg/core/zone"
	"github.com/HiggsNet/photon/pkg/routing"
	photonservice "github.com/HiggsNet/photon/pkg/service"
	"github.com/urfave/cli/v3"
)

func TestServicePublishCLIKeepsCommaDelimitedEndpointsIntact(t *testing.T) {
	service := cmdService()
	publish := commandByName(service.Commands, "publish")
	if publish == nil {
		t.Fatal("publish command is missing")
	}
	var got []string
	publish.Action = func(_ context.Context, cmd *cli.Command) error {
		got = cmd.StringSlice("endpoint")
		return nil
	}
	root := &cli.Command{Name: "photon", Commands: []*cli.Command{service}}
	args := []string{
		"photon", "service", "publish",
		"--endpoint", "local,2a0d:2905:1:4::20,3128",
		"--endpoint", "cn,2a0d:2905:1:5::20,3128",
	}
	if err := root.Run(context.Background(), args); err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := []string{"local,2a0d:2905:1:4::20,3128", "cn,2a0d:2905:1:5::20,3128"}
	if !slices.Equal(got, want) {
		t.Fatalf("endpoint flags = %#v, want %#v", got, want)
	}
}

func TestServiceCLIExposesTableAndLocalViews(t *testing.T) {
	service := cmdService()
	if service.Action == nil {
		t.Fatal("service command does not default to the table view")
	}
	requireCommandFlags(t, service, "filter", "local", "all", "verbose", "json")
	show := commandByName(service.Commands, "show")
	if show == nil {
		t.Fatal("service show command is missing")
	}
	requireCommandFlags(t, show, "filter", "local", "all", "verbose", "json")
	mine := commandByName(service.Commands, "mine")
	if mine == nil {
		t.Fatal("service mine command is missing")
	}
	requireCommandFlags(t, mine, "filter", "all", "verbose", "json")
}

func TestServiceJSONMatchesOnlineAndOffline(t *testing.T) {
	fingerprint := strings.Repeat("ab", 32)
	rt, managed := buildRouteTestRuntimeWithNetwork(t, true, func(network *zone.NetworkState) {
		local := network.Zones["pek.catofes."]
		local.Records["services/trusttunnel"] = &zone.Record{
			Zone: local.Path, Key: "services/trusttunnel", Type: photonservice.RecordTypeTrustTunnel,
			Value: []byte(`{"type":"trusttunnel","endpoints":[{"region":"local","address":"fd42:1::22","port":4433}],"server_name":"trusttunnel.pek.catofes","fingerprint":"` + fingerprint + `"}`),
		}
		remote := network.Zones["catofes."]
		remote.Records["services/http"] = &zone.Record{
			Zone: remote.Path, Key: "services/http", Type: photonservice.RecordTypeHTTP,
			Value: []byte(`{"type":"http","endpoints":[{"region":"cn","address":"fd42:1::21","port":3128}],"auth_required":true}`),
		}
		local.Records["services/http"] = &zone.Record{
			Zone: local.Path, Key: "services/http", Type: photonservice.RecordTypeHTTP,
			Value: []byte(`{"type":"http","endpoints":[{"region":"local","address":"fd42:1::21","port":3128}],"active":false}`),
		}
	})
	t.Setenv("PHOTON_STATE", rt.Config.StatePath)
	socketPath := filepath.Join(rt.Config.DataDir, "photon.sock")
	t.Setenv("PHOTON_CONTROL_SOCKET", socketPath)
	run := func(args ...string) string {
		t.Helper()
		var out strings.Builder
		cmd := rootCommand()
		cmd.Writer = &out
		if err := cmd.Run(t.Context(), append([]string{"photon"}, args...)); err != nil {
			t.Fatalf("photon %v: %v", args, err)
		}
		return out.String()
	}
	decode := func(output string) []map[string]any {
		t.Helper()
		var result struct {
			ManagedZone zone.ZonePath    `json:"managed_zone"`
			Services    []map[string]any `json:"services"`
		}
		if err := json.Unmarshal([]byte(output), &result); err != nil {
			t.Fatalf("decode services: %v, output = %s", err, output)
		}
		if result.ManagedZone != managed || result.Services == nil {
			t.Fatalf("unexpected service response: %s", output)
		}
		return result.Services
	}
	offline := run("services", "--json")
	rows := decode(offline)
	if len(rows) != 2 || rows[0]["auth_required"] != true || rows[0]["password"] != nil ||
		rows[1]["server_name"] != "trusttunnel.pek.catofes" || rows[1]["fingerprint"] != fingerprint ||
		rows[1]["username"] != "photon" || rows[1]["password"] != "" || rows[1]["quic"] != true || rows[1]["udp"] != true {
		t.Fatalf("unexpected public details: %s", offline)
	}
	if local := decode(run("service", "mine", "--json", "--all", "--filter", "HTTP")); len(local) != 1 ||
		local[0]["status"] != "withdrawn" || local[0]["auth_required"] != false {
		t.Fatalf("unexpected local withdrawn services: %v", local)
	}
	if empty := decode(run("services", "show", "--json", "--local", "--filter", "http")); len(empty) != 0 {
		t.Fatalf("unexpected local active HTTP services: %v", empty)
	}

	state, err := openState(rt.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	daemon := newDaemon(rt.Config, state, time.Second, rt.Now)
	daemon.ControlSocketPath = socketPath
	stop, err := daemon.startControlServer(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if online := run("service", "--json", "list"); online != offline {
		t.Fatalf("online and offline service JSON differ:\nonline = %s\noffline = %s", online, offline)
	}
}

func TestServicePublishCLIRejectsEndpointWithExplicitPort(t *testing.T) {
	for _, port := range []string{"1080", "3128"} {
		t.Run(port, func(t *testing.T) {
			root := &cli.Command{
				Name: "photon", Commands: []*cli.Command{cmdService()},
				ExitErrHandler: func(context.Context, *cli.Command, error) {},
			}
			err := root.Run(context.Background(), []string{
				"photon", "service", "publish", "--endpoint", "cn,fd42:1::20,3128", "--port", port,
			})
			if err == nil || !strings.Contains(err.Error(), "--endpoint cannot be combined with --port") {
				t.Fatalf("Run error = %v, want endpoint/port conflict", err)
			}
		})
	}
}

func TestPublishAndWithdrawSOCKS5Service(t *testing.T) {
	managed := zone.ZonePath("pek.catofes.")
	rt, managed := buildRouteTestRuntimeWithNetwork(t, true, func(network *zone.NetworkState) {
		putServiceIPAMRecord(t, network.Zones[zone.RootZone], "ipam/pools/fd42::_16", routing.RecordTypeIPAMPool, routing.IPAMPoolRecord{
			Version: 1, Prefix: "fd42::/16", DelegatedTo: zone.RootZone, Active: true,
		})
		putServiceIPAMRecord(t, network.Zones[zone.RootZone], "ipam/assignments/fd42:1::_64", routing.RecordTypeIPAMAssignment, routing.IPAMAssignmentRecord{
			Version: 1, Prefix: "fd42:1::/64", AssignedTo: managed, Active: true,
		})
	})
	if err := submitServiceMutation(rt.Config, serviceMutationRequest{
		Operation: serviceOperationPublish,
		Endpoints: []photonservice.SOCKS5Endpoint{{Region: "cn-east", Address: "fd42:1::20", Port: 3128}},
	}, rt.Now(), rt.Direct); err != nil {
		t.Fatalf("publish: %v", err)
	}
	common, _, err := loadOfflineOwnerViews(rt.Config)
	if err != nil {
		t.Fatalf("loadOfflineOwnerViews after publish: %v", err)
	}
	record := common.State.Network.Zones[managed].Records["services/socks5"]
	parsed, err := photonservice.ParseSOCKS5Record(record)
	if err != nil || !parsed.IsActive() || record.Version != 1 {
		t.Fatalf("published record = %#v, parsed = %#v, error = %v", record, parsed, err)
	}
	if err := submitServiceMutation(rt.Config, serviceMutationRequest{Operation: serviceOperationWithdraw}, rt.Now(), rt.Direct); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	common, _, err = loadOfflineOwnerViews(rt.Config)
	if err != nil {
		t.Fatalf("loadOfflineOwnerViews after withdraw: %v", err)
	}
	record = common.State.Network.Zones[managed].Records["services/socks5"]
	parsed, err = photonservice.ParseSOCKS5Record(record)
	if err != nil || parsed.IsActive() || record.Version != 2 {
		t.Fatalf("withdrawn record = %#v, parsed = %#v, error = %v", record, parsed, err)
	}
}

func TestPublishSOCKS5ServiceRejectsUnownedAddress(t *testing.T) {
	rt, _ := buildRouteTestRuntime(t)
	if err := submitServiceMutation(rt.Config, serviceMutationRequest{
		Operation: serviceOperationPublish,
		Endpoints: []photonservice.SOCKS5Endpoint{{Region: "cn", Address: "fd42:1::20", Port: 3128}},
	}, rt.Now(), rt.Direct); err == nil {
		t.Fatal("expected unowned address error")
	}
}

func putServiceIPAMRecord(t *testing.T, state *zone.ZoneState, key, recordType string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	state.Records[key] = &zone.Record{Zone: state.Path, Key: key, Type: recordType, Value: data}
}
