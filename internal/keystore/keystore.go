// Package keystore reads tBTC wallet key shares from a keep-client storage
// directory. It only reads: it never creates, moves or modifies files, so it
// is safe to point at a live node's storage or at a backup copy.
//
// The keep-client stores each share under
//
//	<storage>/keystore/tbtc/current/<wallet key>/membership_<n>
//
// and moves the wallet directory to .../archive/<wallet key>/ once the wallet
// is closed on-chain. Files are encrypted with NaCl secretbox using
// SHA-256(operator key file password) as the key.
package keystore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/keep-network/keep-common/pkg/encryption"
	"google.golang.org/protobuf/proto"

	"github.com/keep-network/keep-core/pkg/chain"
	"github.com/keep-network/keep-core/pkg/crypto/secp256k1"
	"github.com/keep-network/keep-core/pkg/protocol/group"
	"github.com/keep-network/keep-core/pkg/tbtc/gen/pb"
	"github.com/keep-network/keep-core/pkg/tecdsa"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
)

const membershipFilePrefix = "membership_"

// Share is one member's key share for one wallet.
type Share struct {
	WalletPublicKey *ecdsa.PublicKey
	PublicKeyHash   [20]byte
	MemberIndex     group.MemberIndex
	SigningGroup    []chain.Address
	PrivateKeyShare *tecdsa.PrivateKeyShare

	Path     string
	Archived bool
}

// PublicKeyHashHex returns the wallet's public key hash as 0x-prefixed hex.
func (s *Share) PublicKeyHashHex() string {
	return "0x" + hex.EncodeToString(s.PublicKeyHash[:])
}

// FileError describes a share file that could not be read.
type FileError struct {
	Path string
	Err  error
}

func (e FileError) Error() string {
	return fmt.Sprintf("%s: %v", e.Path, e.Err)
}

// ResolveTbtcDir finds the tbtc keystore directory given a storage root, a
// keystore directory or the tbtc directory itself.
func ResolveTbtcDir(path string) (string, error) {
	candidates := []string{
		filepath.Join(path, "keystore", "tbtc"),
		filepath.Join(path, "tbtc"),
		path,
	}
	for _, candidate := range candidates {
		if isDir(filepath.Join(candidate, "current")) || isDir(filepath.Join(candidate, "archive")) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf(
		"no tbtc keystore under %s (expected keystore/tbtc/current or keystore/tbtc/archive)",
		path,
	)
}

// Load reads every share under the storage path. Files that cannot be read
// are returned as FileErrors; Load fails only if nothing could be decrypted
// while share files exist, which almost always means a wrong password.
func Load(path, password string) ([]*Share, []FileError, error) {
	dir, err := ResolveTbtcDir(path)
	if err != nil {
		return nil, nil, err
	}

	box := encryption.NewBox(sha256.Sum256([]byte(password)))

	var (
		shares    []*Share
		failures  []FileError
		seen      = make(map[string]bool)
		fileCount int
	)

	// Current shares first, so a share present in both places is reported
	// from its current location.
	for _, area := range []string{"current", "archive"} {
		walletDirs, err := os.ReadDir(filepath.Join(dir, area))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}

		for _, walletDir := range walletDirs {
			if !walletDir.IsDir() {
				continue
			}
			walletPath := filepath.Join(dir, area, walletDir.Name())
			files, err := os.ReadDir(walletPath)
			if err != nil {
				failures = append(failures, FileError{walletPath, err})
				continue
			}
			for _, file := range files {
				if file.IsDir() || !strings.HasPrefix(file.Name(), membershipFilePrefix) {
					continue
				}
				fileCount++
				filePath := filepath.Join(walletPath, file.Name())

				share, err := readShare(filePath, box)
				if err != nil {
					failures = append(failures, FileError{filePath, err})
					continue
				}
				share.Archived = area == "archive"

				key := fmt.Sprintf("%x/%d", share.PublicKeyHash, share.MemberIndex)
				if seen[key] {
					continue
				}
				seen[key] = true
				shares = append(shares, share)
			}
		}
	}

	if fileCount > 0 && len(shares) == 0 {
		return nil, failures, fmt.Errorf(
			"could not decrypt any of %d share files; is the password right?",
			fileCount,
		)
	}

	sort.Slice(shares, func(i, j int) bool {
		c := bytes.Compare(shares[i].PublicKeyHash[:], shares[j].PublicKeyHash[:])
		if c != 0 {
			return c < 0
		}
		return shares[i].MemberIndex < shares[j].MemberIndex
	})

	return shares, failures, nil
}

func readShare(path string, box encryption.Box) (*Share, error) {
	ciphertext, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	plaintext, err := box.Decrypt(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt: %w", err)
	}

	pbSigner := &pb.Signer{}
	if err := proto.Unmarshal(plaintext, pbSigner); err != nil {
		return nil, fmt.Errorf("cannot decode share: %w", err)
	}
	if pbSigner.Wallet == nil {
		return nil, fmt.Errorf("share has no wallet")
	}

	walletPublicKey, err := secp256k1.Unmarshal(pbSigner.Wallet.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("cannot decode wallet public key: %w", err)
	}

	privateKeyShare := &tecdsa.PrivateKeyShare{}
	if err := privateKeyShare.Unmarshal(pbSigner.PrivateKeyShare); err != nil {
		return nil, fmt.Errorf("cannot decode private key share: %w", err)
	}
	sharePublicKey := privateKeyShare.PublicKey()
	if sharePublicKey.X.Cmp(walletPublicKey.X) != 0 ||
		sharePublicKey.Y.Cmp(walletPublicKey.Y) != 0 {
		return nil, fmt.Errorf("key share does not match the wallet public key")
	}

	signingGroup := make([]chain.Address, len(pbSigner.Wallet.SigningGroupOperators))
	for i, operator := range pbSigner.Wallet.SigningGroupOperators {
		signingGroup[i] = chain.Address(operator)
	}

	index := pbSigner.SigningGroupMemberIndex
	if index == 0 || int(index) > len(signingGroup) || index > group.MaxMemberIndex {
		return nil, fmt.Errorf("member index %d out of range", index)
	}

	share := &Share{
		WalletPublicKey: walletPublicKey,
		MemberIndex:     group.MemberIndex(index),
		SigningGroup:    signingGroup,
		PrivateKeyShare: privateKeyShare,
		Path:            path,
	}
	copy(share.PublicKeyHash[:], btcutil.Hash160(compress(walletPublicKey)))
	return share, nil
}

// UncompressedHex returns the 0x04-prefixed uncompressed public key.
func UncompressedHex(publicKey *ecdsa.PublicKey) string {
	return "0x" + hex.EncodeToString(secp256k1.Marshal(publicKey))
}

func compress(publicKey *ecdsa.PublicKey) []byte {
	compressed, err := manifest.CompressedPublicKey(UncompressedHex(publicKey))
	if err != nil {
		// secp256k1.Unmarshal already validated the point.
		panic(err)
	}
	return compressed
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
