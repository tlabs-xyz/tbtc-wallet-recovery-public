package identity_test

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/keep-network/keep-core/pkg/net/libp2p"
	"github.com/keep-network/keep-core/pkg/net/retransmission"
	"github.com/keep-network/keep-core/pkg/operator"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/identity"
)

type acceptAll struct{}

func (acceptAll) Validate(*operator.PublicKey) error { return nil }

// TestPeerIDMatchesKeepCore checks that the peer ID printed by relay-key is
// the one keep-core's libp2p host actually uses.
func TestPeerIDMatchesKeepCore(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	op := identity.FromECDSA(key)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	provider, err := libp2p.Connect(
		ctx,
		libp2p.Config{Bootstrap: true, Port: port},
		op.PrivateKey,
		acceptAll{},
		retransmission.NewTimeTicker(ctx, time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}

	peerID, err := identity.PeerID(op.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if peerID != provider.ID().String() {
		t.Fatalf("peer ID %s, keep-core uses %s", peerID, provider.ID())
	}
}

func TestKeyFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.json")
	created, err := identity.GenerateKeyFile(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identity.GenerateKeyFile(path, "pw"); err == nil {
		t.Fatal("must not overwrite an existing key file")
	}
	loaded, err := identity.LoadOperatorKey(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Address != created.Address {
		t.Fatalf("address changed: %s vs %s", loaded.Address, created.Address)
	}
	if _, err := identity.LoadOperatorKey(path, "wrong"); err == nil {
		t.Fatal("expected wrong password to fail")
	}

	addressing := identity.Addressing{}
	if addressing.PublicKeyBytesToAddress(operator.MarshalUncompressed(loaded.PublicKey)) != loaded.Address {
		t.Fatal("address derivation from bytes differs")
	}
}
