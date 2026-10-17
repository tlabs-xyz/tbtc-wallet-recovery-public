package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/ethereum/go-ethereum/crypto"
)

// CompressedPublicKey parses a 0x-prefixed, 65-byte uncompressed secp256k1
// public key and returns its 33-byte compressed form.
func CompressedPublicKey(uncompressedHex string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(uncompressedHex, "0x"))
	if err != nil {
		return nil, err
	}
	if len(raw) != 65 || raw[0] != 0x04 {
		return nil, fmt.Errorf("want 65-byte uncompressed key, got %d bytes", len(raw))
	}
	if _, err := crypto.UnmarshalPubkey(raw); err != nil {
		return nil, fmt.Errorf("not a valid secp256k1 point: %w", err)
	}

	y := new(big.Int).SetBytes(raw[33:65])
	prefix := byte(0x02)
	if y.Bit(0) == 1 {
		prefix = 0x03
	}
	return append([]byte{prefix}, raw[1:33]...), nil
}

// PublicKeyHashOf returns HASH160 of the compressed form of the given
// uncompressed public key. tBTC wallets are identified by this hash.
func PublicKeyHashOf(uncompressedHex string) ([20]byte, error) {
	var pkh [20]byte
	compressed, err := CompressedPublicKey(uncompressedHex)
	if err != nil {
		return pkh, err
	}
	copy(pkh[:], btcutil.Hash160(compressed))
	return pkh, nil
}

// P2WPKHScript returns the P2WPKH locking script for the given hash.
func P2WPKHScript(pkh []byte) []byte {
	return append([]byte{0x00, 0x14}, pkh...)
}

// P2PKHScript returns the P2PKH locking script for the given hash.
func P2PKHScript(pkh []byte) []byte {
	script := append([]byte{0x76, 0xa9, 0x14}, pkh...)
	return append(script, 0x88, 0xac)
}

// P2WSHScript returns the P2WSH locking script for a witness script.
func P2WSHScript(witnessScript []byte) []byte {
	hash := sha256.Sum256(witnessScript)
	return append([]byte{0x00, 0x20}, hash[:]...)
}

// DepositScript returns the tBTC deposit witness script for the deposit
// parameters, in the same format as keep-core's tbtc.Deposit.Script (the
// variant without extra data):
//
//	<depositor> DROP <blinding factor> DROP
//	DUP HASH160 <wallet PKH> EQUAL
//	IF CHECKSIG
//	ELSE DUP HASH160 <refund PKH> EQUALVERIFY <locktime> CHECKLOCKTIMEVERIFY DROP CHECKSIG
//	ENDIF
func DepositScript(d *Deposit) ([]byte, error) {
	fields := []struct {
		name   string
		value  string
		length int
	}{
		{"depositor", d.Depositor, 20},
		{"blinding factor", d.BlindingFactor, 8},
		{"wallet public key hash", d.WalletPublicKeyHash, 20},
		{"refund public key hash", d.RefundPublicKeyHash, 20},
		{"refund locktime", d.RefundLocktime, 4},
	}
	decoded := make([]string, len(fields))
	for i, field := range fields {
		raw, err := hex.DecodeString(strings.TrimPrefix(field.value, "0x"))
		if err != nil {
			return nil, fmt.Errorf("deposit %s: %w", field.name, err)
		}
		if len(raw) != field.length {
			return nil, fmt.Errorf("deposit %s: want %d bytes, got %d", field.name, field.length, len(raw))
		}
		decoded[i] = hex.EncodeToString(raw)
	}
	return hex.DecodeString(fmt.Sprintf(
		"14%s7508%s7576a914%s8763ac6776a914%s8804%sb175ac68",
		decoded[0], decoded[1], decoded[2], decoded[3], decoded[4],
	))
}

// IsP2WPKH reports whether script is the P2WPKH script for pkh.
func IsP2WPKH(script, pkh []byte) bool {
	return len(pkh) == 20 && bytes.Equal(script, P2WPKHScript(pkh))
}

// IsP2PKH reports whether script is the P2PKH script for pkh.
func IsP2PKH(script, pkh []byte) bool {
	return len(pkh) == 20 && bytes.Equal(script, P2PKHScript(pkh))
}
