// Package manifest defines the recovery manifest: the single file that every
// participant must hold byte-for-byte before any signing starts. It fixes the
// wallets, the inputs being spent, the destination, the fee, the signing
// members for each wallet and the session parameters.
//
// Participants compare the manifest's SHA-256 hash out of band. The hash also
// namespaces every network channel used by the session, so two participants
// holding different manifests never exchange protocol messages.
package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/ethereum/go-ethereum/common"
)

// Version is the manifest format version understood by this tool.
const Version = 1

// Manifest describes one recovery transaction and the session that signs it.
type Manifest struct {
	Version     int    `json:"version"`
	Network     string `json:"network"`
	Description string `json:"description"`

	// HonestThreshold is the minimum number of signing members per wallet.
	// tBTC v2 ECDSA wallets use 51 (EcdsaDkgValidator.groupThreshold).
	HonestThreshold int `json:"honestThreshold"`

	Session Session `json:"session"`

	// Participants lists the operator addresses expected to take part.
	Participants []string `json:"participants"`

	Wallets []Wallet `json:"wallets"`
	Inputs  []Input  `json:"inputs"`
	Output  Output   `json:"output"`

	FeeRate int64 `json:"feeRateSatPerVByte"`
	Fee     int64 `json:"fee"`

	// Skipped records closed wallets left out of this transaction and why.
	Skipped []Skipped `json:"skipped,omitempty"`
}

// Session holds the parameters shared by all participants of a signing run.
type Session struct {
	// StartTime is the Unix time at which slots begin. Slot n starts at
	// StartTime + n*(AnnounceSeconds+SigningSeconds) and belongs to input
	// n mod len(Inputs).
	StartTime       int64 `json:"startTime"`
	AnnounceSeconds int   `json:"announceSeconds"`
	SigningSeconds  int   `json:"signingSeconds"`

	// MaxAttempts is the number of rounds over all inputs; each input gets
	// one attempt per round.
	MaxAttempts int `json:"maxAttempts"`

	// Relays are libp2p multiaddrs (with /p2p/<peer id>) of the relay nodes
	// every participant connects to.
	Relays []string `json:"relays"`

	// RelayOperators are the Ethereum-style addresses of the relay identities.
	// They are admitted by every participant's connection allowlist.
	RelayOperators []string `json:"relayOperators"`
}

// SlotSeconds returns the length of one attempt slot.
func (s Session) SlotSeconds() int64 {
	return int64(s.AnnounceSeconds + s.SigningSeconds)
}

// Wallet describes one closed tBTC wallet whose BTC is being recovered.
type Wallet struct {
	PublicKeyHash string `json:"publicKeyHash"` // 0x-prefixed, 20 bytes
	WalletID      string `json:"walletId"`      // 0x-prefixed, 32 bytes
	PublicKey     string `json:"publicKey"`     // 0x04-prefixed uncompressed, 65 bytes

	// SigningGroup lists the operator address of each member, in member
	// index order (index 1 first). It must equal the list stored in every
	// member's key share file.
	SigningGroup []string `json:"signingGroup"`

	// SigningMembers lists the member indexes (1-based) that take part in
	// signing for this wallet. All other members are excluded.
	SigningMembers []int `json:"signingMembers"`
}

// Input is one UTXO controlled by a closed wallet.
type Input struct {
	Wallet       string `json:"wallet"` // public key hash of the owning wallet
	TxID         string `json:"txid"`   // display (RPC) byte order
	Vout         uint32 `json:"vout"`
	Value        int64  `json:"value"`
	ScriptPubKey string `json:"scriptPubKey"` // hex
}

// Output is the single output of the recovery transaction.
type Output struct {
	ScriptPubKey string   `json:"scriptPubKey"` // hex
	Address      string   `json:"address,omitempty"`
	Value        int64    `json:"value"`
	Deposit      *Deposit `json:"deposit,omitempty"`
}

// Deposit holds the tBTC deposit parameters when the output is a tBTC
// deposit script. The depositor must later call Bridge.revealDeposit itself.
type Deposit struct {
	Depositor           string `json:"depositor"`           // Ethereum address
	BlindingFactor      string `json:"blindingFactor"`      // 8 bytes hex
	WalletPublicKeyHash string `json:"walletPublicKeyHash"` // live target wallet
	RefundPublicKeyHash string `json:"refundPublicKeyHash"`
	RefundLocktime      string `json:"refundLocktime"` // 4 bytes hex, as in script
}

// Skipped is a closed wallet left out of the transaction.
type Skipped struct {
	PublicKeyHash string `json:"publicKeyHash"`
	Value         int64  `json:"value"`
	Reason        string `json:"reason"`
}

// Load reads a manifest file and returns it with the hex SHA-256 of the
// exact file bytes.
func Load(path string) (*Manifest, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("cannot read manifest: %w", err)
	}
	return Parse(raw)
}

// Parse decodes manifest bytes and returns the manifest with the hex SHA-256
// of the bytes.
func Parse(raw []byte) (*Manifest, string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()

	m := &Manifest{}
	if err := decoder.Decode(m); err != nil {
		return nil, "", fmt.Errorf("cannot parse manifest: %w", err)
	}

	sum := sha256.Sum256(raw)
	return m, hex.EncodeToString(sum[:]), nil
}

// Marshal serialises the manifest in its canonical file form.
func Marshal(m *Manifest) ([]byte, error) {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// Write serialises the manifest and writes it to path. It returns the hex
// SHA-256 of the written bytes.
func Write(path string, m *Manifest) (string, error) {
	raw, err := Marshal(m)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ChannelPrefix returns the prefix of every network channel used for the
// manifest with the given hash.
func ChannelPrefix(hash string) string {
	return "tbtc-recovery-" + hash[:16]
}

// WalletByHash returns the wallet with the given public key hash.
func (m *Manifest) WalletByHash(pkh string) (*Wallet, bool) {
	for i := range m.Wallets {
		if strings.EqualFold(m.Wallets[i].PublicKeyHash, pkh) {
			return &m.Wallets[i], true
		}
	}
	return nil, false
}

// TotalInputValue returns the sum of all input values.
func (m *Manifest) TotalInputValue() int64 {
	var total int64
	for _, input := range m.Inputs {
		total += input.Value
	}
	return total
}

// Validate checks the manifest's internal consistency. It does not consult
// any blockchain; see the verify command for that.
func (m *Manifest) Validate() error {
	if m.Version != Version {
		return fmt.Errorf("unsupported manifest version %d", m.Version)
	}
	if m.Network != "mainnet" && m.Network != "testnet" && m.Network != "regtest" {
		return fmt.Errorf("unknown network %q", m.Network)
	}
	if m.HonestThreshold < 1 {
		return fmt.Errorf("honest threshold must be positive")
	}
	if m.Session.AnnounceSeconds < 5 || m.Session.SigningSeconds < 10 {
		return fmt.Errorf("session windows are too short")
	}
	if m.Session.MaxAttempts < 1 {
		return fmt.Errorf("max attempts must be positive")
	}
	if len(m.Session.Relays) == 0 {
		return fmt.Errorf("no relays")
	}
	if len(m.Session.RelayOperators) != len(m.Session.Relays) {
		return fmt.Errorf("each relay needs exactly one relay operator address")
	}
	for _, address := range m.Session.RelayOperators {
		if !common.IsHexAddress(address) {
			return fmt.Errorf("invalid relay operator address %q", address)
		}
	}

	participants := make(map[string]bool)
	for _, address := range m.Participants {
		if !common.IsHexAddress(address) {
			return fmt.Errorf("invalid participant address %q", address)
		}
		participants[strings.ToLower(address)] = true
	}

	wallets := make(map[string]*Wallet)
	for i := range m.Wallets {
		w := &m.Wallets[i]
		key := strings.ToLower(w.PublicKeyHash)
		if _, exists := wallets[key]; exists {
			return fmt.Errorf("duplicate wallet %s", w.PublicKeyHash)
		}
		wallets[key] = w

		if err := checkHex(w.PublicKeyHash, 20); err != nil {
			return fmt.Errorf("wallet %s: public key hash: %w", w.PublicKeyHash, err)
		}
		if err := checkHex(w.WalletID, 32); err != nil {
			return fmt.Errorf("wallet %s: wallet id: %w", w.PublicKeyHash, err)
		}
		pkh, err := PublicKeyHashOf(w.PublicKey)
		if err != nil {
			return fmt.Errorf("wallet %s: public key: %w", w.PublicKeyHash, err)
		}
		if !strings.EqualFold("0x"+hex.EncodeToString(pkh[:]), w.PublicKeyHash) {
			return fmt.Errorf("wallet %s: public key does not hash to the wallet", w.PublicKeyHash)
		}

		if len(w.SigningGroup) == 0 || len(w.SigningGroup) > 255 {
			return fmt.Errorf("wallet %s: bad signing group size %d", w.PublicKeyHash, len(w.SigningGroup))
		}
		for _, address := range w.SigningGroup {
			if !common.IsHexAddress(address) {
				return fmt.Errorf("wallet %s: invalid group address %q", w.PublicKeyHash, address)
			}
		}

		if !sort.IntsAreSorted(w.SigningMembers) {
			return fmt.Errorf("wallet %s: signing members are not sorted", w.PublicKeyHash)
		}
		if len(w.SigningMembers) < m.HonestThreshold {
			return fmt.Errorf(
				"wallet %s: %d signing members, need at least %d",
				w.PublicKeyHash, len(w.SigningMembers), m.HonestThreshold,
			)
		}
		previous := 0
		for _, index := range w.SigningMembers {
			if index <= previous || index > len(w.SigningGroup) {
				return fmt.Errorf("wallet %s: bad signing member index %d", w.PublicKeyHash, index)
			}
			previous = index
			operator := strings.ToLower(w.SigningGroup[index-1])
			if !participants[operator] {
				return fmt.Errorf(
					"wallet %s: member %d belongs to %s, who is not a participant",
					w.PublicKeyHash, index, w.SigningGroup[index-1],
				)
			}
		}
	}

	if len(m.Inputs) == 0 {
		return fmt.Errorf("no inputs")
	}
	outpoints := make(map[string]bool)
	for i, input := range m.Inputs {
		w, ok := wallets[strings.ToLower(input.Wallet)]
		if !ok {
			return fmt.Errorf("input %d: unknown wallet %s", i, input.Wallet)
		}
		if err := checkHex("0x"+input.TxID, 32); err != nil {
			return fmt.Errorf("input %d: txid: %w", i, err)
		}
		outpoint := fmt.Sprintf("%s:%d", strings.ToLower(input.TxID), input.Vout)
		if outpoints[outpoint] {
			return fmt.Errorf("input %d: duplicate outpoint %s", i, outpoint)
		}
		outpoints[outpoint] = true
		if input.Value <= 0 {
			return fmt.Errorf("input %d: non-positive value", i)
		}
		script, err := hex.DecodeString(input.ScriptPubKey)
		if err != nil {
			return fmt.Errorf("input %d: script: %w", i, err)
		}
		pkh, _ := hex.DecodeString(strings.TrimPrefix(w.PublicKeyHash, "0x"))
		if !IsP2WPKH(script, pkh) && !IsP2PKH(script, pkh) {
			return fmt.Errorf("input %d: script is not P2WPKH/P2PKH for wallet %s", i, w.PublicKeyHash)
		}
	}

	if m.Fee <= 0 || m.FeeRate <= 0 {
		return fmt.Errorf("fee and fee rate must be positive")
	}
	if m.Output.Value+m.Fee != m.TotalInputValue() {
		return fmt.Errorf(
			"output %d + fee %d does not equal inputs %d",
			m.Output.Value, m.Fee, m.TotalInputValue(),
		)
	}
	if m.Output.Value < 546 {
		return fmt.Errorf("output value %d is dust", m.Output.Value)
	}
	if script, err := hex.DecodeString(m.Output.ScriptPubKey); err != nil || len(script) == 0 {
		return fmt.Errorf("output script is not valid hex")
	}

	return nil
}

func checkHex(value string, length int) error {
	if !strings.HasPrefix(value, "0x") {
		return fmt.Errorf("missing 0x prefix")
	}
	decoded, err := hex.DecodeString(value[2:])
	if err != nil {
		return err
	}
	if len(decoded) != length {
		return fmt.Errorf("want %d bytes, got %d", length, len(decoded))
	}
	return nil
}
