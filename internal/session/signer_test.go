package session_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	stdnet "net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bnb-chain/tss-lib/ecdsa/keygen"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ipfs/go-log/v2"

	"github.com/keep-network/keep-core/pkg/chain"
	"github.com/keep-network/keep-core/pkg/net"
	"github.com/keep-network/keep-core/pkg/net/local"
	"github.com/keep-network/keep-core/pkg/protocol/group"
	"github.com/keep-network/keep-core/pkg/tecdsa"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/btctx"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/identity"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/keystore"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/session"
)

// The keep-core test fixtures are a 3-of-5 tECDSA group generated with the
// real DKG protocol.
const (
	fixtureGroupSize       = 5
	fixtureHonestThreshold = 3
	fixtureDir             = "../../third_party/keep-core/pkg/internal/tecdsatest/testdata"
)

func loadFixtureShares(t *testing.T) []*tecdsa.PrivateKeyShare {
	t.Helper()
	shares := make([]*tecdsa.PrivateKeyShare, fixtureGroupSize)
	for i := range shares {
		raw, err := os.ReadFile(filepath.Join(fixtureDir, fmt.Sprintf("private_key_share_data_%d.json", i)))
		if err != nil {
			t.Fatalf("fixture %d: %v (is the keep-core submodule checked out?)", i, err)
		}
		var data keygen.LocalPartySaveData
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		shares[i] = tecdsa.NewPrivateKeyShare(data)
	}
	return shares
}

func randomTxID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func newOperator(t *testing.T) *identity.Operator {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return identity.FromECDSA(key)
}

// fixture is a recovery session for the 3-of-5 fixture wallet. Operator A
// holds members 1 and 2, B holds 3, and C holds 4 and 5. A and B take part;
// C is excluded. The wallet has two inputs, one P2WPKH and one P2PKH.
type fixture struct {
	manifest   *manifest.Manifest
	hash       string
	sigHashes  [][]byte
	unsigned   *btctx.Unsigned
	operators  []*identity.Operator
	compressed []byte
	sharesOf   func(op int) []*keystore.Share
}

func newFixture(t *testing.T, relay *identity.Operator, relayAddress string) *fixture {
	t.Helper()

	privateKeyShares := loadFixtureShares(t)
	walletPublicKey := privateKeyShares[0].PublicKey()
	uncompressed := keystore.UncompressedHex(walletPublicKey)
	compressed, err := manifest.CompressedPublicKey(uncompressed)
	if err != nil {
		t.Fatal(err)
	}
	pkh := btcutil.Hash160(compressed)
	pkhHex := "0x" + hex.EncodeToString(pkh)

	operators := []*identity.Operator{newOperator(t), newOperator(t), newOperator(t)}
	owner := []int{0, 0, 1, 2, 2}
	signingGroup := make([]string, fixtureGroupSize)
	chainGroup := make([]chain.Address, fixtureGroupSize)
	for i := range signingGroup {
		signingGroup[i] = operators[owner[i]].Address.String()
		chainGroup[i] = operators[owner[i]].Address
	}

	scripts := [][]byte{manifest.P2WPKHScript(pkh), manifest.P2PKHScript(pkh)}
	destination := manifest.P2WPKHScript(make([]byte, 20))
	fee := btctx.EstimateVSize(scripts, len(destination)) * 2

	m := &manifest.Manifest{
		Version:         manifest.Version,
		Network:         "regtest",
		HonestThreshold: fixtureHonestThreshold,
		Session: manifest.Session{
			StartTime:       time.Now().Unix(),
			AnnounceSeconds: 5,
			SigningSeconds:  90,
			MaxAttempts:     3,
			Relays:          []string{relayAddress},
			RelayOperators:  []string{relay.Address.String()},
		},
		Participants: []string{operators[0].Address.String(), operators[1].Address.String()},
		Wallets: []manifest.Wallet{{
			PublicKeyHash:  pkhHex,
			WalletID:       "0x" + strings.Repeat("11", 32),
			PublicKey:      uncompressed,
			SigningGroup:   signingGroup,
			SigningMembers: []int{1, 2, 3},
		}},
		Inputs: []manifest.Input{
			{Wallet: pkhHex, TxID: randomTxID(t), Vout: 0, Value: 60_000, ScriptPubKey: hex.EncodeToString(scripts[0])},
			{Wallet: pkhHex, TxID: randomTxID(t), Vout: 3, Value: 40_000, ScriptPubKey: hex.EncodeToString(scripts[1])},
		},
		Output:  manifest.Output{ScriptPubKey: hex.EncodeToString(destination), Value: 100_000 - fee},
		FeeRate: 2,
		Fee:     fee,
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	raw, err := manifest.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	m, hash, err := manifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}

	unsigned, err := btctx.Build(m)
	if err != nil {
		t.Fatal(err)
	}
	sigHashes, err := unsigned.SigHashes()
	if err != nil {
		t.Fatal(err)
	}

	return &fixture{
		manifest:   m,
		hash:       hash,
		sigHashes:  sigHashes,
		unsigned:   unsigned,
		operators:  operators,
		compressed: compressed,
		sharesOf: func(op int) []*keystore.Share {
			var shares []*keystore.Share
			for i := range privateKeyShares {
				if owner[i] != op {
					continue
				}
				share := &keystore.Share{
					WalletPublicKey: walletPublicKey,
					MemberIndex:     group.MemberIndex(i + 1),
					SigningGroup:    chainGroup,
					PrivateKeyShare: privateKeyShares[i],
				}
				copy(share.PublicKeyHash[:], pkh)
				shares = append(shares, share)
			}
			return shares
		},
	}
}

// runSigners runs operators A and B to completion with the given providers
// and returns their signature file paths.
func (f *fixture) runSigners(t *testing.T, ctx context.Context, providers []net.Provider) []string {
	t.Helper()
	dir := t.TempDir()
	paths := make([]string, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for op := 0; op < 2; op++ {
		paths[op] = filepath.Join(dir, fmt.Sprintf("op%d.json", op))
		store, err := session.OpenResultStore(paths[op], f.manifest, f.sigHashes)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := session.NewSigner(ctx, session.SignerConfig{
			Manifest:     f.manifest,
			ManifestHash: f.hash,
			Provider:     providers[op],
			Operator:     f.operators[op],
			Shares:       f.sharesOf(op),
			Store:        store,
			Logger:       log.Logger(fmt.Sprintf("op%d", op)),
		})
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(op int) {
			defer wg.Done()
			errs[op] = signer.Run(ctx)
		}(op)
	}
	wg.Wait()
	for op, err := range errs {
		if err != nil {
			t.Fatalf("operator %d: %v", op, err)
		}
	}
	return paths
}

// assemble builds the final transaction from signature files and checks it
// passes Bitcoin script verification.
func (f *fixture) assemble(t *testing.T, paths []string) {
	t.Helper()
	results, err := session.LoadResults(paths, f.manifest, f.sigHashes)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != len(f.manifest.Inputs) {
		t.Fatalf("got %d signatures, want %d", len(results), len(f.manifest.Inputs))
	}
	signatures := make([]btctx.Signature, len(f.manifest.Inputs))
	publicKeys := make([][]byte, len(f.manifest.Inputs))
	for i := range f.manifest.Inputs {
		signatures[i], err = results[i].Signature()
		if err != nil {
			t.Fatal(err)
		}
		publicKeys[i] = f.compressed
	}
	tx, err := f.unsigned.Assemble(signatures, publicKeys)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	if len(tx.TxIn[0].Witness) != 2 || len(tx.TxIn[1].SignatureScript) == 0 {
		t.Fatalf("unexpected input encoding")
	}
}

// TestSigningSession runs a full recovery session over keep-core's
// in-process network and checks the assembled transaction.
func TestSigningSession(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the tECDSA signing protocol")
	}
	_ = log.SetLogLevel("*", "warn")

	f := newFixture(t, newOperator(t), "/ip4/127.0.0.1/tcp/1/p2p/unused")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	paths := f.runSigners(t, ctx, []net.Provider{
		local.ConnectWithKey(f.operators[0].PublicKey),
		local.ConnectWithKey(f.operators[1].PublicKey),
	})
	f.assemble(t, paths)
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*stdnet.TCPAddr).Port
}

// TestSigningSessionOverLibp2p runs the same session over real libp2p hosts
// on localhost: a relay and two signers that only know the relay. It checks
// that the allowlist admits the participants, that the relay forwards the
// protocol messages, and that it collects both signatures.
func TestSigningSessionOverLibp2p(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the tECDSA signing protocol over libp2p")
	}
	_ = log.SetLogLevel("*", "warn")

	relay := newOperator(t)
	relayPort := freePort(t)
	peerID, err := identity.PeerID(relay.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, relay, fmt.Sprintf("/ip4/127.0.0.1/tcp/%d/p2p/%s", relayPort, peerID))

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	relayProvider, err := session.Connect(ctx, f.manifest, relay, session.NetworkConfig{Port: relayPort, Relay: true})
	if err != nil {
		t.Fatal(err)
	}
	relayPath := filepath.Join(t.TempDir(), "relay.json")
	relayStore, err := session.OpenResultStore(relayPath, f.manifest, f.sigHashes)
	if err != nil {
		t.Fatal(err)
	}
	r, err := session.NewRelay(ctx, f.manifest, f.hash, relayProvider, relayStore, log.Logger("relay"))
	if err != nil {
		t.Fatal(err)
	}
	go r.Run(ctx)

	providers := make([]net.Provider, 2)
	for op := range providers {
		providers[op], err = session.Connect(ctx, f.manifest, f.operators[op], session.NetworkConfig{Port: freePort(t)})
		if err != nil {
			t.Fatal(err)
		}
	}

	// An operator outside the manifest must not be able to join.
	outsider := newOperator(t)
	outsiderProvider, err := session.Connect(ctx, f.manifest, outsider, session.NetworkConfig{Port: freePort(t)})
	if err == nil {
		time.Sleep(3 * time.Second)
		for _, connected := range relayProvider.ConnectionManager().ConnectedPeers() {
			if connected == outsiderProvider.ID().String() {
				t.Fatal("relay accepted a connection from an operator outside the manifest")
			}
		}
	}

	paths := f.runSigners(t, ctx, providers)

	// The relay collects both signatures from the results channel.
	deadline := time.Now().Add(30 * time.Second)
	for relayStore.Count() < len(f.manifest.Inputs) && time.Now().Before(deadline) {
		time.Sleep(time.Second)
	}
	if relayStore.Count() != len(f.manifest.Inputs) {
		t.Fatalf("relay collected %d signatures, want %d", relayStore.Count(), len(f.manifest.Inputs))
	}

	f.assemble(t, paths)
	f.assemble(t, []string{relayPath}) // the relay's file alone is enough
}

// TestPlanSharesRejectsForeignShares checks that a node cannot sign with a
// share that the manifest assigns to a different operator.
func TestPlanSharesRejectsForeignShares(t *testing.T) {
	privateKeyShares := loadFixtureShares(t)
	walletPublicKey := privateKeyShares[0].PublicKey()
	uncompressed := keystore.UncompressedHex(walletPublicKey)
	pkh, err := manifest.PublicKeyHashOf(uncompressed)
	if err != nil {
		t.Fatal(err)
	}

	opA, opB := newOperator(t), newOperator(t)
	groupAddresses := []string{opA.Address.String(), opB.Address.String(), opB.Address.String(), opB.Address.String(), opB.Address.String()}
	chainGroup := make([]chain.Address, len(groupAddresses))
	for i, address := range groupAddresses {
		chainGroup[i] = chain.Address(address)
	}
	m := &manifest.Manifest{Wallets: []manifest.Wallet{{
		PublicKeyHash:  "0x" + hex.EncodeToString(pkh[:]),
		PublicKey:      uncompressed,
		SigningGroup:   groupAddresses,
		SigningMembers: []int{1, 2, 3},
	}}}

	share := &keystore.Share{
		WalletPublicKey: walletPublicKey,
		PublicKeyHash:   pkh,
		MemberIndex:     2, // belongs to B
		SigningGroup:    chainGroup,
		PrivateKeyShare: privateKeyShares[1],
	}

	if _, err := session.PlanShares(m, opA.Address.String(), []*keystore.Share{share}); err == nil {
		t.Fatal("expected a share owned by another operator to be rejected")
	}
	planned, err := session.PlanShares(m, opB.Address.String(), []*keystore.Share{share})
	if err != nil {
		t.Fatal(err)
	}
	if len(planned) != 1 {
		t.Fatalf("expected the share to be planned")
	}
}
