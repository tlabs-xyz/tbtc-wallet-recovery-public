package session

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/btctx"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
)

const resultMessageType = "tbtc-recovery/signature"

// Result is a finished signature for one input.
type Result struct {
	Input   int    `json:"input"`
	Wallet  string `json:"wallet"`
	SigHash string `json:"sighash"`
	R       string `json:"r"`
	S       string `json:"s"`
}

// Signature returns the parsed signature.
func (r Result) Signature() (btctx.Signature, error) {
	rBytes, err := hex.DecodeString(r.R)
	if err != nil {
		return btctx.Signature{}, err
	}
	sBytes, err := hex.DecodeString(r.S)
	if err != nil {
		return btctx.Signature{}, err
	}
	return btctx.Signature{
		R: new(big.Int).SetBytes(rBytes),
		S: new(big.Int).SetBytes(sBytes),
	}, nil
}

// resultMessage carries a Result over the results channel.
type resultMessage struct {
	Result
}

func (rm *resultMessage) Type() string { return resultMessageType }

func (rm *resultMessage) Marshal() ([]byte, error) { return json.Marshal(rm.Result) }

func (rm *resultMessage) Unmarshal(bytes []byte) error {
	return json.Unmarshal(bytes, &rm.Result)
}

// CheckResult verifies that a result is a valid signature by the right wallet
// over the right signature hash for its input.
func CheckResult(m *manifest.Manifest, sigHashes [][]byte, result Result) error {
	if result.Input < 0 || result.Input >= len(m.Inputs) {
		return fmt.Errorf("input %d out of range", result.Input)
	}
	input := m.Inputs[result.Input]
	if !strings.EqualFold(input.Wallet, result.Wallet) {
		return fmt.Errorf("input %d belongs to %s, not %s", result.Input, input.Wallet, result.Wallet)
	}
	if result.SigHash != hex.EncodeToString(sigHashes[result.Input]) {
		return fmt.Errorf("input %d: signature hash does not match the manifest", result.Input)
	}

	wallet, ok := m.WalletByHash(input.Wallet)
	if !ok {
		return fmt.Errorf("unknown wallet %s", input.Wallet)
	}
	compressed, err := manifest.CompressedPublicKey(wallet.PublicKey)
	if err != nil {
		return err
	}
	publicKey, err := btcec.ParsePubKey(compressed)
	if err != nil {
		return err
	}

	signature, err := result.Signature()
	if err != nil {
		return err
	}
	if !VerifySignature(publicKey, sigHashes[result.Input], signature) {
		return fmt.Errorf("input %d: signature does not verify", result.Input)
	}
	return nil
}

// VerifySignature checks an ECDSA signature over a 32-byte hash.
func VerifySignature(publicKey *btcec.PublicKey, hash []byte, signature btctx.Signature) bool {
	var r, s btcec.ModNScalar
	if signature.R == nil || signature.S == nil {
		return false
	}
	if overflow := r.SetByteSlice(signature.R.Bytes()); overflow || r.IsZero() {
		return false
	}
	if overflow := s.SetByteSlice(signature.S.Bytes()); overflow || s.IsZero() {
		return false
	}
	return btcecdsa.NewSignature(&r, &s).Verify(hash, publicKey)
}

// ResultStore keeps verified results and persists them as a JSON file.
type ResultStore struct {
	mutex     sync.Mutex
	path      string
	manifest  *manifest.Manifest
	sigHashes [][]byte
	results   map[int]Result
}

// OpenResultStore loads any results already saved at path, keeping only
// those that verify against the manifest.
func OpenResultStore(path string, m *manifest.Manifest, sigHashes [][]byte) (*ResultStore, error) {
	store := &ResultStore{
		path:      path,
		manifest:  m,
		sigHashes: sigHashes,
		results:   make(map[int]Result),
	}

	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return store, nil
	}
	if err != nil {
		return nil, err
	}

	var saved []Result
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, fmt.Errorf("cannot parse %s: %w", path, err)
	}
	for _, result := range saved {
		if err := CheckResult(m, sigHashes, result); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		store.results[result.Input] = result
	}
	return store, nil
}

// Add verifies and stores a result. It returns true if the result is new.
func (rs *ResultStore) Add(result Result) (bool, error) {
	if err := CheckResult(rs.manifest, rs.sigHashes, result); err != nil {
		return false, err
	}

	rs.mutex.Lock()
	defer rs.mutex.Unlock()

	if _, exists := rs.results[result.Input]; exists {
		return false, nil
	}
	rs.results[result.Input] = result
	return true, rs.saveLocked()
}

// Get returns the stored result for an input.
func (rs *ResultStore) Get(input int) (Result, bool) {
	rs.mutex.Lock()
	defer rs.mutex.Unlock()
	result, exists := rs.results[input]
	return result, exists
}

// Count returns the number of stored results.
func (rs *ResultStore) Count() int {
	rs.mutex.Lock()
	defer rs.mutex.Unlock()
	return len(rs.results)
}

// All returns the stored results ordered by input.
func (rs *ResultStore) All() []Result {
	rs.mutex.Lock()
	defer rs.mutex.Unlock()
	return rs.sortedLocked()
}

func (rs *ResultStore) sortedLocked() []Result {
	results := make([]Result, 0, len(rs.results))
	for _, result := range rs.results {
		results = append(results, result)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Input < results[j].Input })
	return results
}

func (rs *ResultStore) saveLocked() error {
	raw, err := json.MarshalIndent(rs.sortedLocked(), "", "  ")
	if err != nil {
		return err
	}
	temporary := rs.path + ".tmp"
	if err := os.WriteFile(temporary, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(temporary, rs.path)
}

// LoadResults reads result files and returns the verified results by input.
// Every result in every file must verify; for an input signed more than once
// any of the valid signatures can be used.
func LoadResults(paths []string, m *manifest.Manifest, sigHashes [][]byte) (map[int]Result, error) {
	results := make(map[int]Result)
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var saved []Result
		if err := json.Unmarshal(raw, &saved); err != nil {
			return nil, fmt.Errorf("cannot parse %s: %w", path, err)
		}
		for _, result := range saved {
			if err := CheckResult(m, sigHashes, result); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			results[result.Input] = result
		}
	}
	return results, nil
}
