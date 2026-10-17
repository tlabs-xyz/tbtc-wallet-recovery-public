// Package plan builds a recovery manifest from chain data: the closed
// wallets and their signing groups from Ethereum, and the wallets' unspent
// outputs from Bitcoin.
package plan

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/ethereum/go-ethereum/common"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/btctx"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/esplora"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/ethchain"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
)

// Options configures manifest building.
type Options struct {
	Description string
	FromBlock   uint64

	// Participants are the operator addresses that committed to sign.
	Participants []string

	// Exactly one destination: an address or tBTC deposit parameters.
	DestinationAddress string
	Deposit            *manifest.Deposit

	FeeRate         int64 // sat/vB
	MinInputValue   int64 // smaller UTXOs are left out
	HonestThreshold int

	// TargetSigners, if positive, limits each wallet's signing members to
	// the fewest participating operators whose members reach this number.
	// Every signing member must be online in the same slot, so fewer
	// operators per wallet means fewer ways for an attempt to stall. Zero
	// uses every participating member.
	TargetSigners int

	// Wallets, if set, limits the plan to these public key hashes.
	Wallets []string

	Session manifest.Session
}

// Report describes what the planner found.
type Report struct {
	ClosedWallets int
	Included      int
	Skipped       []manifest.Skipped
	Dust          int64
}

// Build queries the chains and returns the manifest.
func Build(
	ctx context.Context,
	eth *ethchain.Client,
	btc *esplora.Client,
	options Options,
) (*manifest.Manifest, *Report, error) {
	params := &chaincfg.MainNetParams

	if (options.DestinationAddress == "") == (options.Deposit == nil) {
		return nil, nil, fmt.Errorf("give exactly one of a destination address or deposit parameters")
	}
	output, err := destination(options, params)
	if err != nil {
		return nil, nil, err
	}

	participants := make(map[string]bool)
	var participantList []string
	for _, address := range options.Participants {
		if !common.IsHexAddress(address) {
			return nil, nil, fmt.Errorf("invalid participant %q", address)
		}
		checksummed := common.HexToAddress(address).Hex()
		if !participants[strings.ToLower(checksummed)] {
			participants[strings.ToLower(checksummed)] = true
			participantList = append(participantList, checksummed)
		}
	}
	sort.Strings(participantList)

	onlyWallets := make(map[string]bool)
	for _, pkh := range options.Wallets {
		onlyWallets[strings.ToLower(pkh)] = true
	}

	closed, err := eth.ClosedWallets(ctx, options.FromBlock)
	if err != nil {
		return nil, nil, fmt.Errorf("closed wallets: %w", err)
	}
	dkgResults, err := eth.WalletDkgResults(ctx, options.FromBlock)
	if err != nil {
		return nil, nil, fmt.Errorf("DKG results: %w", err)
	}

	var allIDs []uint32
	for _, wallet := range closed {
		if result, ok := dkgResults[wallet.WalletID]; ok {
			allIDs = append(allIDs, result.SigningGroupIDs()...)
		}
	}
	operators, err := eth.OperatorAddresses(ctx, allIDs)
	if err != nil {
		return nil, nil, fmt.Errorf("operator addresses: %w", err)
	}

	m := &manifest.Manifest{
		Version:         manifest.Version,
		Network:         "mainnet",
		Description:     options.Description,
		HonestThreshold: options.HonestThreshold,
		Session:         options.Session,
		Participants:    participantList,
		FeeRate:         options.FeeRate,
	}
	report := &Report{ClosedWallets: len(closed)}
	var inputScripts [][]byte

	for _, closedWallet := range closed {
		pkhHex := "0x" + hex.EncodeToString(closedWallet.PublicKeyHash[:])
		if len(onlyWallets) > 0 && !onlyWallets[pkhHex] {
			continue
		}

		bridgeWallet, err := eth.Wallet(ctx, closedWallet.PublicKeyHash)
		if err != nil {
			return nil, nil, fmt.Errorf("wallet %s: %w", pkhHex, err)
		}
		if bridgeWallet.State != ethchain.StateClosed {
			report.Skipped = append(report.Skipped, manifest.Skipped{
				PublicKeyHash: pkhHex,
				Reason:        "Bridge state is " + bridgeWallet.State.String() + ", not Closed",
			})
			continue
		}

		utxos, dust, err := walletUTXOs(ctx, btc, closedWallet.PublicKeyHash, params, options.MinInputValue)
		if err != nil {
			return nil, nil, fmt.Errorf("wallet %s: %w", pkhHex, err)
		}
		report.Dust += dust
		if len(utxos) == 0 {
			continue
		}
		var walletValue int64
		for _, utxo := range utxos {
			walletValue += utxo.Value
		}

		result, ok := dkgResults[closedWallet.WalletID]
		if !ok {
			return nil, nil, fmt.Errorf("wallet %s: no DKG result found", pkhHex)
		}
		if len(result.GroupPublicKey) != 64 {
			return nil, nil, fmt.Errorf("wallet %s: unexpected group public key length", pkhHex)
		}
		publicKey := "0x04" + hex.EncodeToString(result.GroupPublicKey)
		derived, err := manifest.PublicKeyHashOf(publicKey)
		if err != nil || derived != closedWallet.PublicKeyHash {
			return nil, nil, fmt.Errorf("wallet %s: DKG public key does not match the wallet", pkhHex)
		}

		ids := result.SigningGroupIDs()
		group := make([]string, len(ids))
		for i, id := range ids {
			group[i] = operators[id].Hex()
		}
		signing := selectSigners(group, participants, options.TargetSigners)

		if len(signing) < options.HonestThreshold {
			report.Skipped = append(report.Skipped, manifest.Skipped{
				PublicKeyHash: pkhHex,
				Value:         walletValue,
				Reason: fmt.Sprintf(
					"participants hold %d of %d members; %d needed",
					len(signing), len(ids), options.HonestThreshold,
				),
			})
			continue
		}

		m.Wallets = append(m.Wallets, manifest.Wallet{
			PublicKeyHash:  pkhHex,
			WalletID:       "0x" + hex.EncodeToString(closedWallet.WalletID[:]),
			PublicKey:      publicKey,
			SigningGroup:   group,
			SigningMembers: signing,
		})
		for _, utxo := range utxos {
			m.Inputs = append(m.Inputs, utxo)
			script, _ := hex.DecodeString(utxo.ScriptPubKey)
			inputScripts = append(inputScripts, script)
		}
		report.Included++
	}

	m.Skipped = report.Skipped
	if len(m.Inputs) == 0 {
		return nil, report, fmt.Errorf("no recoverable inputs")
	}

	outputScript, _ := hex.DecodeString(output.ScriptPubKey)
	m.Fee = btctx.EstimateVSize(inputScripts, len(outputScript)) * options.FeeRate
	output.Value = m.TotalInputValue() - m.Fee
	m.Output = *output

	if err := m.Validate(); err != nil {
		return nil, report, err
	}
	return m, report, nil
}

// selectSigners returns the member indexes (ascending) that sign for a
// wallet. With a positive target it takes participating operators in order
// of most members first (ties by address) until their members reach the
// target; otherwise it takes every participating member.
func selectSigners(group []string, participants map[string]bool, target int) []int {
	members := make(map[string][]int)
	var operators []string
	for i, address := range group {
		key := strings.ToLower(address)
		if !participants[key] {
			continue
		}
		if _, seen := members[key]; !seen {
			operators = append(operators, key)
		}
		members[key] = append(members[key], i+1)
	}
	sort.Slice(operators, func(i, j int) bool {
		a, b := len(members[operators[i]]), len(members[operators[j]])
		if a != b {
			return a > b
		}
		return operators[i] < operators[j]
	})

	var signing []int
	for _, operator := range operators {
		if target > 0 && len(signing) >= target {
			break
		}
		signing = append(signing, members[operator]...)
	}
	sort.Ints(signing)
	return signing
}

// walletUTXOs returns the wallet's confirmed P2WPKH and P2PKH outputs worth
// at least minValue, sorted by outpoint, and the total value left out.
func walletUTXOs(
	ctx context.Context,
	btc *esplora.Client,
	pkh [20]byte,
	params *chaincfg.Params,
	minValue int64,
) ([]manifest.Input, int64, error) {
	witness, err := btcutil.NewAddressWitnessPubKeyHash(pkh[:], params)
	if err != nil {
		return nil, 0, err
	}
	legacy, err := btcutil.NewAddressPubKeyHash(pkh[:], params)
	if err != nil {
		return nil, 0, err
	}

	var (
		inputs []manifest.Input
		dust   int64
	)
	for _, address := range []btcutil.Address{witness, legacy} {
		script, err := txscript.PayToAddrScript(address)
		if err != nil {
			return nil, 0, err
		}
		utxos, err := btc.AddressUTXOs(ctx, address.EncodeAddress())
		if err != nil {
			return nil, 0, err
		}
		for _, utxo := range utxos {
			if !utxo.Confirmed || utxo.Value < minValue {
				dust += utxo.Value
				continue
			}
			inputs = append(inputs, manifest.Input{
				Wallet:       "0x" + hex.EncodeToString(pkh[:]),
				TxID:         utxo.TxID,
				Vout:         utxo.Vout,
				Value:        utxo.Value,
				ScriptPubKey: hex.EncodeToString(script),
			})
		}
	}

	sort.Slice(inputs, func(i, j int) bool {
		if inputs[i].TxID != inputs[j].TxID {
			return inputs[i].TxID < inputs[j].TxID
		}
		return inputs[i].Vout < inputs[j].Vout
	})
	return inputs, dust, nil
}

func destination(options Options, params *chaincfg.Params) (*manifest.Output, error) {
	if options.Deposit != nil {
		witnessScript, err := manifest.DepositScript(options.Deposit)
		if err != nil {
			return nil, err
		}
		script := manifest.P2WSHScript(witnessScript)
		address, err := btcutil.NewAddressWitnessScriptHash(script[2:], params)
		if err != nil {
			return nil, err
		}
		return &manifest.Output{
			ScriptPubKey: hex.EncodeToString(script),
			Address:      address.EncodeAddress(),
			Deposit:      options.Deposit,
		}, nil
	}

	address, err := btcutil.DecodeAddress(options.DestinationAddress, params)
	if err != nil {
		return nil, fmt.Errorf("destination address: %w", err)
	}
	if !address.IsForNet(params) {
		return nil, fmt.Errorf("destination address is not a mainnet address")
	}
	script, err := txscript.PayToAddrScript(address)
	if err != nil {
		return nil, err
	}
	return &manifest.Output{
		ScriptPubKey: hex.EncodeToString(script),
		Address:      address.EncodeAddress(),
	}, nil
}
