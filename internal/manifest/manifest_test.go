package manifest_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/keep-network/keep-core/pkg/chain"
	"github.com/keep-network/keep-core/pkg/tbtc"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
)

func validManifest(t *testing.T) *manifest.Manifest {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	uncompressed := "0x" + hex.EncodeToString(crypto.FromECDSAPub(&key.PublicKey))
	pkh, err := manifest.PublicKeyHashOf(uncompressed)
	if err != nil {
		t.Fatal(err)
	}
	a := "0x1111111111111111111111111111111111111111"
	b := "0x2222222222222222222222222222222222222222"

	return &manifest.Manifest{
		Version:         manifest.Version,
		Network:         "mainnet",
		HonestThreshold: 2,
		Session: manifest.Session{
			StartTime: 1, AnnounceSeconds: 60, SigningSeconds: 300, MaxAttempts: 3,
			Relays:         []string{"/ip4/127.0.0.1/tcp/3920/p2p/x"},
			RelayOperators: []string{"0x9999999999999999999999999999999999999999"},
		},
		Participants: []string{a, b},
		Wallets: []manifest.Wallet{{
			PublicKeyHash:  "0x" + hex.EncodeToString(pkh[:]),
			WalletID:       "0x" + strings.Repeat("ab", 32),
			PublicKey:      uncompressed,
			SigningGroup:   []string{a, b, "0x3333333333333333333333333333333333333333"},
			SigningMembers: []int{1, 2},
		}},
		Inputs: []manifest.Input{{
			Wallet:       "0x" + hex.EncodeToString(pkh[:]),
			TxID:         strings.Repeat("cd", 32),
			Vout:         1,
			Value:        50_000,
			ScriptPubKey: hex.EncodeToString(manifest.P2WPKHScript(pkh[:])),
		}},
		Output:  manifest.Output{ScriptPubKey: hex.EncodeToString(manifest.P2WPKHScript(make([]byte, 20))), Value: 49_000},
		FeeRate: 5,
		Fee:     1_000,
	}
}

func TestValidate(t *testing.T) {
	if err := validManifest(t).Validate(); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}

	cases := map[string]func(m *manifest.Manifest){
		"too few signers":       func(m *manifest.Manifest) { m.Wallets[0].SigningMembers = []int{1} },
		"non-participant signs": func(m *manifest.Manifest) { m.Wallets[0].SigningMembers = []int{1, 3} },
		"unsorted members":      func(m *manifest.Manifest) { m.Wallets[0].SigningMembers = []int{2, 1} },
		"wrong public key": func(m *manifest.Manifest) {
			m.Wallets[0].PublicKeyHash = "0x" + strings.Repeat("00", 20)
			m.Inputs[0].Wallet = m.Wallets[0].PublicKeyHash
		},
		"foreign script": func(m *manifest.Manifest) {
			m.Inputs[0].ScriptPubKey = hex.EncodeToString(manifest.P2WPKHScript(make([]byte, 20)))
		},
		"value mismatch": func(m *manifest.Manifest) { m.Output.Value++ },
		"duplicate input": func(m *manifest.Manifest) {
			m.Inputs = append(m.Inputs, m.Inputs[0])
			m.Output.Value += m.Inputs[0].Value
		},
		"dust output":           func(m *manifest.Manifest) { m.Fee = m.Inputs[0].Value - 100; m.Output.Value = 100 },
		"missing relay address": func(m *manifest.Manifest) { m.Session.RelayOperators = nil },
	}
	for name, mutate := range cases {
		m := validManifest(t)
		mutate(m)
		if err := m.Validate(); err == nil {
			t.Errorf("%s: expected validation to fail", name)
		}
	}
}

func TestRoundTripHash(t *testing.T) {
	raw, err := manifest.Marshal(validManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	_, first, err := manifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := manifest.Parse(append(raw, ' '))
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("hash must change with the file bytes")
	}
	if _, _, err := manifest.Parse([]byte(`{"version":1,"unknown":true}`)); err == nil {
		t.Fatal("unknown fields must be rejected")
	}
}

// TestDepositScriptMatchesKeepCore checks the deposit script against
// keep-core's implementation.
func TestDepositScriptMatchesKeepCore(t *testing.T) {
	d := &manifest.Deposit{
		Depositor:           "0x934B98637cA318a4D6E7CA6ffd1690b8e77df637",
		BlindingFactor:      "0xf9f0c90d00039523",
		WalletPublicKeyHash: "0x8db50eb52063ea9d98b3eac91489a90f738986f6",
		RefundPublicKeyHash: "0x28e081f285138ccbe389c1eb8985716230129f89",
		RefundLocktime:      "0x60bcea61",
	}
	ours, err := manifest.DepositScript(d)
	if err != nil {
		t.Fatal(err)
	}

	decode := func(s string) []byte {
		b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	reference := &tbtc.Deposit{Depositor: chain.Address(d.Depositor)}
	copy(reference.BlindingFactor[:], decode(d.BlindingFactor))
	copy(reference.WalletPublicKeyHash[:], decode(d.WalletPublicKeyHash))
	copy(reference.RefundPublicKeyHash[:], decode(d.RefundPublicKeyHash))
	copy(reference.RefundLocktime[:], decode(d.RefundLocktime))
	theirs, err := reference.Script()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(ours) != hex.EncodeToString(theirs) {
		t.Fatalf("deposit script differs from keep-core:\n%x\n%x", ours, theirs)
	}
}
