package state

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HiggsNet/photon/pkg/service"
)

func TestProxyV2PublicationAndWithdrawal(t *testing.T) {
	install, _ := identityInstallFixture(t)
	store := NewStore(&VerifiedState{ManagedZone: install.ManagedZone, Network: install.Network, IdentityPrivateKey: install.IdentityPrivateKey}, nil, nil)
	now := time.Unix(1800000000, 0)
	lease := service.ProxyV2Lease{Active: true, ExpiresAt: now.Add(time.Hour).Unix()}
	body := func(value any) json.RawMessage {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	id := service.ProxyV2Record{Key: service.ProxyV2IdentityKey, Type: service.ProxyV2IdentityType, Value: body(service.ProxyV2Identity{
		ProxyV2Lease: lease, PublicKey: base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
	})}
	tls := service.ProxyV2Record{Key: service.ProxyV2TLSPrefix + "node", Type: service.ProxyV2TLSType, Value: body(service.ProxyV2TLS{
		ProxyV2Lease: lease, Pins: []string{strings.Repeat("ab", 32)},
	})}
	endpoint := func(name, role string, relay *service.ProxyV2RelayPolicy) service.ProxyV2Record {
		return service.ProxyV2Record{Key: service.ProxyV2EndpointPrefix + name, Type: service.ProxyV2EndpointType, Value: body(service.ProxyV2Endpoint{
			ProxyV2Lease: lease, Role: role, Relay: relay,
			Bindings: []service.ProxyV2Binding{{
				Transport: "h2", TLSID: "node", Protocols: []string{"tcp"},
				Addresses: []service.ProxyV2Address{{Source: "route-local", Via: []string{"photon"}, PortSet: "mesh"}},
				PortSets:  map[string]service.ProxyV2Ports{"mesh": {Current: service.ProxyV2Port{Generation: 1, Port: 24500}}},
			}},
		})}
	}
	relay := endpoint("relay", "relay", &service.ProxyV2RelayPolicy{})
	exit, otherExit := endpoint("exit", "exit", nil), endpoint("other", "exit", nil)
	apply := func(records ...service.ProxyV2Record) (LocalIntentResult, error) {
		return store.ApplyLocalIntent(t.Context(), ProxyV2Intent{Publication: service.ProxyV2Publication{Records: records, Replace: true}}, now)
	}
	invalid := tls
	invalid.Key = "unrelated/key"
	if _, err := apply(id, invalid); err == nil {
		t.Fatal("invalid record accepted")
	}
	if got := store.ReadView().State.Network.Zones[install.ManagedZone].Records[id.Key]; got != nil {
		t.Fatal("partial publication")
	}
	if result, err := apply(id, tls); err != nil || !result.Committed {
		t.Fatalf("valid publication: %+v %v", result, err)
	}
	if result, err := apply(id, tls); err != nil || result.Committed {
		t.Fatalf("same publication changed revision: %+v %v", result, err)
	}
	if _, err := apply(id, tls, relay, exit, otherExit); err != nil {
		t.Fatal(err)
	}
	withdraw := func(keys ...string) (LocalIntentResult, error) {
		return store.ApplyLocalIntent(t.Context(), ProxyV2Intent{Publication: service.ProxyV2Publication{Withdraw: keys}}, now)
	}
	if _, err := withdraw(exit.Key, "unrelated/key"); err == nil {
		t.Fatal("unrelated withdrawal key accepted")
	}
	checkLease := func(key string, active bool, version uint64) {
		t.Helper()
		record := store.ReadView().State.Network.Zones[install.ManagedZone].Records[key]
		if record == nil {
			t.Fatalf("missing record %s", key)
		}
		_, lease, err := service.ParseProxyV2Record(service.ProxyV2Record{Key: key, Type: record.Type, Value: record.Value})
		if err != nil || lease.Active != active || record.Version != version {
			t.Fatalf("%s: lease %+v, version %d, error %v", key, lease, record.Version, err)
		}
	}
	checkLease(exit.Key, true, 1)
	if result, err := withdraw(exit.Key); err != nil || !result.Committed {
		t.Fatalf("withdraw exit: %+v %v", result, err)
	}
	checkLease(exit.Key, false, 2)
	for _, record := range []service.ProxyV2Record{id, relay, otherExit, tls} {
		checkLease(record.Key, true, 1)
	}
	if result, err := withdraw(exit.Key); err != nil || result.Committed {
		t.Fatalf("repeated withdrawal: %+v %v", result, err)
	}
	if result, err := withdraw(id.Key, relay.Key); err != nil || !result.Committed {
		t.Fatalf("withdraw identity and relay: %+v %v", result, err)
	}
	checkLease(id.Key, false, 2)
	checkLease(relay.Key, false, 2)
	checkLease(otherExit.Key, true, 1)
	checkLease(tls.Key, true, 1)
	if _, err := apply(id); err != nil {
		t.Fatal(err)
	}
	checkLease(id.Key, true, 3)
	checkLease(tls.Key, false, 2)
	checkLease(otherExit.Key, false, 2)
}
