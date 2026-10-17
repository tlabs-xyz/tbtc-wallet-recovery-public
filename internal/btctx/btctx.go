// Package btctx builds the unsigned recovery transaction from a manifest,
// computes the signature hashes every signing group signs, and assembles the
// final transaction once all signatures are in. Assembly runs every input
// through the btcd script engine, so a transaction that would be rejected by
// Bitcoin nodes is never produced.
package btctx

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
)

// TxVersion is the version of the recovery transaction.
const TxVersion = 1

// Signature is an ECDSA signature over one input's signature hash.
type Signature struct {
	R *big.Int
	S *big.Int
}

// Unsigned is the recovery transaction before signatures are applied.
type Unsigned struct {
	Tx *wire.MsgTx

	prevOuts *txscript.MultiPrevOutFetcher
	scripts  [][]byte
	values   []int64
}

// Build creates the unsigned transaction described by the manifest. Inputs
// keep the manifest order; the transaction has a single output.
func Build(m *manifest.Manifest) (*Unsigned, error) {
	tx := wire.NewMsgTx(TxVersion)
	u := &Unsigned{
		Tx:       tx,
		prevOuts: txscript.NewMultiPrevOutFetcher(nil),
	}

	for i, input := range m.Inputs {
		hash, err := chainhash.NewHashFromStr(input.TxID)
		if err != nil {
			return nil, fmt.Errorf("input %d: txid: %w", i, err)
		}
		script, err := hex.DecodeString(input.ScriptPubKey)
		if err != nil {
			return nil, fmt.Errorf("input %d: script: %w", i, err)
		}

		outpoint := wire.NewOutPoint(hash, input.Vout)
		tx.AddTxIn(wire.NewTxIn(outpoint, nil, nil))
		u.prevOuts.AddPrevOut(*outpoint, wire.NewTxOut(input.Value, script))
		u.scripts = append(u.scripts, script)
		u.values = append(u.values, input.Value)
	}

	outputScript, err := hex.DecodeString(m.Output.ScriptPubKey)
	if err != nil {
		return nil, fmt.Errorf("output script: %w", err)
	}
	tx.AddTxOut(wire.NewTxOut(m.Output.Value, outputScript))

	return u, nil
}

// SigHashes returns the SIGHASH_ALL signature hash of every input, in input
// order. P2WPKH inputs use BIP-143; P2PKH inputs use the legacy algorithm.
func (u *Unsigned) SigHashes() ([][]byte, error) {
	fragments := txscript.NewTxSigHashes(u.Tx, u.prevOuts)

	hashes := make([][]byte, len(u.Tx.TxIn))
	for i := range u.Tx.TxIn {
		var (
			hash []byte
			err  error
		)
		if txscript.IsPayToWitnessPubKeyHash(u.scripts[i]) {
			hash, err = txscript.CalcWitnessSigHash(
				u.scripts[i], fragments, txscript.SigHashAll, u.Tx, i, u.values[i],
			)
		} else {
			hash, err = txscript.CalcSignatureHash(
				u.scripts[i], txscript.SigHashAll, u.Tx, i,
			)
		}
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}
		hashes[i] = hash
	}
	return hashes, nil
}

// Assemble applies the signatures and the matching compressed public keys to
// a copy of the transaction and verifies every input with the script engine.
func (u *Unsigned) Assemble(
	signatures []Signature,
	publicKeys [][]byte,
) (*wire.MsgTx, error) {
	if len(signatures) != len(u.Tx.TxIn) || len(publicKeys) != len(u.Tx.TxIn) {
		return nil, fmt.Errorf(
			"need %d signatures and keys, got %d and %d",
			len(u.Tx.TxIn), len(signatures), len(publicKeys),
		)
	}

	hashes, err := u.SigHashes()
	if err != nil {
		return nil, err
	}

	tx := u.Tx.Copy()
	for i, input := range tx.TxIn {
		sig, err := encodeSignature(signatures[i])
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}

		publicKey, err := btcec.ParsePubKey(publicKeys[i])
		if err != nil {
			return nil, fmt.Errorf("input %d: public key: %w", i, err)
		}
		parsed, err := btcecdsa.ParseDERSignature(sig)
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}
		if !parsed.Verify(hashes[i], publicKey) {
			return nil, fmt.Errorf("input %d: signature does not verify", i)
		}

		withHashType := append(sig, byte(txscript.SigHashAll))
		if txscript.IsPayToWitnessPubKeyHash(u.scripts[i]) {
			input.Witness = wire.TxWitness{withHashType, publicKeys[i]}
		} else {
			script, err := txscript.NewScriptBuilder().
				AddData(withHashType).
				AddData(publicKeys[i]).
				Script()
			if err != nil {
				return nil, fmt.Errorf("input %d: %w", i, err)
			}
			input.SignatureScript = script
		}
	}

	if err := u.verify(tx); err != nil {
		return nil, err
	}
	return tx, nil
}

func (u *Unsigned) verify(tx *wire.MsgTx) error {
	fragments := txscript.NewTxSigHashes(tx, u.prevOuts)
	for i := range tx.TxIn {
		engine, err := txscript.NewEngine(
			u.scripts[i], tx, i, txscript.StandardVerifyFlags,
			nil, fragments, u.values[i], u.prevOuts,
		)
		if err != nil {
			return fmt.Errorf("input %d: %w", i, err)
		}
		if err := engine.Execute(); err != nil {
			return fmt.Errorf("input %d fails script verification: %w", i, err)
		}
	}
	return nil
}

// encodeSignature returns the strict DER encoding of the signature with a
// low S value, as required by Bitcoin standardness rules.
func encodeSignature(signature Signature) ([]byte, error) {
	var r, s btcec.ModNScalar
	if signature.R == nil || signature.S == nil {
		return nil, fmt.Errorf("missing signature component")
	}
	if overflow := r.SetByteSlice(signature.R.Bytes()); overflow || r.IsZero() {
		return nil, fmt.Errorf("invalid R")
	}
	if overflow := s.SetByteSlice(signature.S.Bytes()); overflow || s.IsZero() {
		return nil, fmt.Errorf("invalid S")
	}
	return btcecdsa.NewSignature(&r, &s).Serialize(), nil
}

// Serialize returns the network serialisation of a transaction.
func Serialize(tx *wire.MsgTx) ([]byte, error) {
	var buffer bytes.Buffer
	if err := tx.Serialize(&buffer); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// EstimateVSize returns an upper bound on the virtual size of the signed
// transaction, assuming 72-byte DER signatures.
func EstimateVSize(inputScripts [][]byte, outputScriptLength int) int64 {
	const (
		signatureLength = 73 // DER (max 72) + sighash byte
		publicKeyLength = 33
	)

	inputs := len(inputScripts)
	base := 4 + varIntLength(inputs) + varIntLength(1) + 8 +
		varIntLength(outputScriptLength) + outputScriptLength + 4
	witness := 0
	hasWitness := false

	for _, script := range inputScripts {
		base += 32 + 4 + 4 // outpoint, sequence
		if txscript.IsPayToWitnessPubKeyHash(script) {
			hasWitness = true
			base += varIntLength(0)
			witness += varIntLength(2) +
				varIntLength(signatureLength) + signatureLength +
				varIntLength(publicKeyLength) + publicKeyLength
		} else {
			scriptSig := 1 + signatureLength + 1 + publicKeyLength
			base += varIntLength(scriptSig) + scriptSig
			witness += varIntLength(0)
		}
	}

	weight := base * 4
	if hasWitness {
		weight += 2 + witness // marker, flag, witness data
	}
	return int64((weight + 3) / 4)
}

func varIntLength(n int) int {
	switch {
	case n < 0xfd:
		return 1
	case n <= 0xffff:
		return 3
	case n <= 0xffffffff:
		return 5
	default:
		return 9
	}
}
