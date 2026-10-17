// Package verify checks a manifest against Ethereum and Bitcoin before any
// signing. The checks that protect operators run inside `sign` as well, so a
// participant cannot skip them.
package verify

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/btctx"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/esplora"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/ethchain"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
)

// Report summarises a verified manifest.
type Report struct {
	Hash          string
	Wallets       int
	Inputs        int
	Total         int64
	Fee           int64
	OutputValue   int64
	OutputAddress string
	FeeRate       float64 // sat/vB, on the estimated size
	SigHashes     [][]byte
	Warnings      []string
}

// Check validates the manifest and checks it against both chains:
//
//   - every wallet is Closed on the Bridge, with the manifest's wallet ID, so
//     no signature can ever move BTC of a wallet the protocol still uses;
//   - every input exists with the manifest's script and value, is confirmed
//     and is unspent;
//   - the output address matches the script, and for a tBTC deposit the
//     script matches the deposit parameters and the target wallet is Live.
func Check(
	ctx context.Context,
	m *manifest.Manifest,
	hash string,
	eth *ethchain.Client,
	btc *esplora.Client,
) (*Report, error) {
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if m.Network != "mainnet" {
		return nil, fmt.Errorf("chain checks support mainnet manifests only")
	}

	chainID, err := eth.ChainID(ctx)
	if err != nil {
		return nil, fmt.Errorf("ethereum: %w", err)
	}
	if chainID.Int64() != 1 {
		return nil, fmt.Errorf("ethereum endpoint is chain %s, not mainnet", chainID)
	}

	for _, wallet := range m.Wallets {
		var pkh [20]byte
		raw, _ := hex.DecodeString(strings.TrimPrefix(wallet.PublicKeyHash, "0x"))
		copy(pkh[:], raw)

		record, err := eth.Wallet(ctx, pkh)
		if err != nil {
			return nil, fmt.Errorf("wallet %s: %w", wallet.PublicKeyHash, err)
		}
		if record.State != ethchain.StateClosed {
			return nil, fmt.Errorf(
				"wallet %s is %s on the Bridge; only Closed wallets may be signed for",
				wallet.PublicKeyHash, record.State,
			)
		}
		if !strings.EqualFold("0x"+hex.EncodeToString(record.EcdsaWalletID[:]), wallet.WalletID) {
			return nil, fmt.Errorf("wallet %s: wallet ID differs from the Bridge", wallet.PublicKeyHash)
		}
	}

	var scripts [][]byte
	for i, input := range m.Inputs {
		output, err := btc.TxOutput(ctx, input.TxID, input.Vout)
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}
		if !strings.EqualFold(output.ScriptPubKey, input.ScriptPubKey) || output.Value != input.Value {
			return nil, fmt.Errorf("input %d: output on chain differs from the manifest", i)
		}
		if !output.Confirmed {
			return nil, fmt.Errorf("input %d: transaction is unconfirmed", i)
		}
		spent, err := btc.IsSpent(ctx, input.TxID, input.Vout)
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}
		if spent {
			return nil, fmt.Errorf("input %d: %s:%d is already spent", i, input.TxID, input.Vout)
		}
		script, _ := hex.DecodeString(input.ScriptPubKey)
		scripts = append(scripts, script)
	}

	outputScript, _ := hex.DecodeString(m.Output.ScriptPubKey)
	_, addresses, _, err := txscript.ExtractPkScriptAddrs(outputScript, &chaincfg.MainNetParams)
	if err != nil || len(addresses) != 1 {
		return nil, fmt.Errorf("output script is not a standard single-address script")
	}
	outputAddress := addresses[0].EncodeAddress()
	if m.Output.Address != "" && m.Output.Address != outputAddress {
		return nil, fmt.Errorf("output address %s does not match its script (%s)", m.Output.Address, outputAddress)
	}

	if m.Output.Deposit != nil {
		witnessScript, err := manifest.DepositScript(m.Output.Deposit)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(manifest.P2WSHScript(witnessScript), outputScript) {
			return nil, fmt.Errorf("output script does not match the deposit parameters")
		}
		var target [20]byte
		raw, _ := hex.DecodeString(strings.TrimPrefix(m.Output.Deposit.WalletPublicKeyHash, "0x"))
		copy(target[:], raw)
		record, err := eth.Wallet(ctx, target)
		if err != nil {
			return nil, fmt.Errorf("deposit target wallet: %w", err)
		}
		if record.State != ethchain.StateLive {
			return nil, fmt.Errorf("deposit target wallet is %s, not Live", record.State)
		}
	}

	unsigned, err := btctx.Build(m)
	if err != nil {
		return nil, err
	}
	sigHashes, err := unsigned.SigHashes()
	if err != nil {
		return nil, err
	}

	report := &Report{
		Hash:          hash,
		Wallets:       len(m.Wallets),
		Inputs:        len(m.Inputs),
		Total:         m.TotalInputValue(),
		Fee:           m.Fee,
		OutputValue:   m.Output.Value,
		OutputAddress: outputAddress,
		SigHashes:     sigHashes,
	}
	vsize := btctx.EstimateVSize(scripts, len(outputScript))
	report.FeeRate = float64(m.Fee) / float64(vsize)
	if report.FeeRate > 50 {
		report.Warnings = append(report.Warnings, fmt.Sprintf("fee rate %.1f sat/vB is high", report.FeeRate))
	}
	if m.Fee*20 > report.Total {
		report.Warnings = append(report.Warnings, "fee is more than 5% of the recovered value")
	}
	return report, nil
}
