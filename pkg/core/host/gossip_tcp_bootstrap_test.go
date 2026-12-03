package host

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	corestate "github.com/HiggsNet/photon/pkg/core/state"
	"github.com/HiggsNet/photon/pkg/core/zone"
	photoncrypto "github.com/HiggsNet/photon/pkg/crypto"
)

func TestGossipTCPDelegationProofRequiresTrustedRootAndCertifiedKey(t *testing.T) {
	newKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return public, private
	}
	root, rootPrivate := newKey()
	wrongKey, wrongPrivate := newKey()
	serverKey, _ := newKey()
	const server zone.ZonePath = "bootstrap."
	pending, err := corestate.NewPendingIdentity("new.", root, wrongPrivate)
	if err != nil {
		t.Fatal(err)
	}
	store := corestate.NewStore(pending.Verified, nil, nil)
	defer store.Close()
	transport := tcpTransport{state: store, rootKey: root, now: time.Now}
	proof := func(signer ed25519.PrivateKey) []byte {
		t.Helper()
		delegation := &zone.Delegation{ZoneName: server, Authority: zone.ZoneAuthority{
			Zone: server, Epoch: 1, Threshold: 1, Keys: []zone.AuthorizedKey{{Key: serverKey}},
		}}
		if err := photoncrypto.SignDelegation(delegation, zone.RootZone, signer); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal([]*zone.Delegation{delegation})
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	valid := proof(rootPrivate)
	if err := transport.verifyBootstrapProof(server, serverKey, valid); err != nil {
		t.Fatalf("valid bootstrap proof rejected: %v", err)
	}
	if err := transport.authorize(server.String(), serverKey, valid); err != nil {
		t.Fatalf("valid ordinary peer proof rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		peer zone.ZonePath
		key  ed25519.PublicKey
		data []byte
	}{
		{"wrong root", server, serverKey, proof(wrongPrivate)},
		{"wrong certificate key", server, wrongKey, valid},
		{"wrong bootstrap name", "other.", serverKey, valid},
		{"missing proof", server, serverKey, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := transport.verifyBootstrapProof(tc.peer, tc.key, tc.data); !errors.Is(err, errTCPObjectPullAuthentication) {
				t.Fatalf("unexpected bootstrap verification result: %v", err)
			}
			if err := transport.authorize(tc.peer.String(), tc.key, tc.data); !errors.Is(err, errTCPObjectPullAuthentication) {
				t.Fatalf("unexpected ordinary peer verification result: %v", err)
			}
		})
	}
	if store.ReadView().State.Network.Zones[server] != nil {
		t.Fatal("handshake proof was persisted instead of being used only for authentication")
	}
}
