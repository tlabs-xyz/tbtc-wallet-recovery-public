package btctx_test

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/btctx"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
)

// TestAssembleAndEstimate signs a two-input transaction (P2WPKH and P2PKH)
// with an ordinary key, assembles it, and checks the size estimate is an
// upper bound.
func TestAssembleAndEstimate(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	compressed := crypto.CompressPubkey(&key.PublicKey)
	pkh := btcutil.Hash160(compressed)
	pkhHex := "0x" + hex.EncodeToString(pkh)

	destination := manifest.P2WSHScript([]byte{0x51})
	scripts := [][]byte{manifest.P2WPKHScript(pkh), manifest.P2PKHScript(pkh)}
	m := &manifest.Manifest{
		Inputs: []manifest.Input{
			{Wallet: pkhHex, TxID: strings.Repeat("aa", 32), Vout: 0, Value: 70_000, ScriptPubKey: hex.EncodeToString(scripts[0])},
			{Wallet: pkhHex, TxID: strings.Repeat("bb", 32), Vout: 2, Value: 30_000, ScriptPubKey: hex.EncodeToString(scripts[1])},
		},
		Output: manifest.Output{ScriptPubKey: hex.EncodeToString(destination), Value: 99_000},
	}

	unsigned, err := btctx.Build(m)
	if err != nil {
		t.Fatal(err)
	}
	hashes, err := unsigned.SigHashes()
	if err != nil {
		t.Fatal(err)
	}

	signatures := make([]btctx.Signature, len(hashes))
	keys := make([][]byte, len(hashes))
	for i, hash := range hashes {
		sig, err := crypto.Sign(hash, key)
		if err != nil {
			t.Fatal(err)
		}
		signatures[i] = btctx.Signature{R: new(big.Int).SetBytes(sig[:32]), S: new(big.Int).SetBytes(sig[32:64])}
		keys[i] = compressed
	}

	tx, err := unsigned.Assemble(signatures, keys)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	vsize := (blockchain.GetTransactionWeight(btcutil.NewTx(tx)) + 3) / 4
	estimate := btctx.EstimateVSize(scripts, len(destination))
	if vsize > estimate {
		t.Fatalf("estimate %d is below the real vsize %d", estimate, vsize)
	}
	if estimate-vsize > 4 {
		t.Fatalf("estimate %d is far above the real vsize %d", estimate, vsize)
	}

	// A signature over the wrong input must be rejected.
	signatures[0], signatures[1] = signatures[1], signatures[0]
	if _, err := unsigned.Assemble(signatures, keys); err == nil {
		t.Fatal("expected swapped signatures to be rejected")
	}

	// High-S signatures are normalised to low S rather than rejected.
	n := crypto.S256().Params().N
	signatures[0], signatures[1] = signatures[1], signatures[0]
	signatures[0].S = new(big.Int).Sub(n, signatures[0].S)
	if _, err := unsigned.Assemble(signatures, keys); err != nil {
		t.Fatalf("high-S signature: %v", err)
	}
}
