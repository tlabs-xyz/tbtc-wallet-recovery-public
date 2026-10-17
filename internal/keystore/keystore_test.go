package keystore_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bnb-chain/tss-lib/ecdsa/keygen"
	"github.com/keep-network/keep-common/pkg/encryption"
	"google.golang.org/protobuf/proto"

	"github.com/keep-network/keep-core/pkg/crypto/secp256k1"
	"github.com/keep-network/keep-core/pkg/tbtc/gen/pb"
	"github.com/keep-network/keep-core/pkg/tecdsa"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/keystore"
)

const fixtureDir = "../../third_party/keep-core/pkg/internal/tecdsatest/testdata"

func fixtureShare(t *testing.T, i int) *tecdsa.PrivateKeyShare {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixtureDir, fmt.Sprintf("private_key_share_data_%d.json", i)))
	if err != nil {
		t.Fatal(err)
	}
	var data keygen.LocalPartySaveData
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	return tecdsa.NewPrivateKeyShare(data)
}

// writeShare writes a share file exactly as keep-client's encrypted
// protected persistence does.
func writeShare(t *testing.T, dir, password string, share *tecdsa.PrivateKeyShare, member uint32, group []string) {
	t.Helper()
	shareBytes, err := share.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := proto.Marshal(&pb.Signer{
		Wallet: &pb.Wallet{
			PublicKey:             secp256k1.Marshal(share.PublicKey()),
			SigningGroupOperators: group,
		},
		SigningGroupMemberIndex: member,
		PrivateKeyShare:         shareBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := encryption.NewBox(sha256.Sum256([]byte(password))).Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("membership_%d", member)), ciphertext, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadCurrentAndArchived(t *testing.T) {
	root := t.TempDir()
	tbtc := filepath.Join(root, "keystore", "tbtc")
	group := []string{
		"0x1111111111111111111111111111111111111111",
		"0x2222222222222222222222222222222222222222",
		"0x2222222222222222222222222222222222222222",
		"0x3333333333333333333333333333333333333333",
		"0x3333333333333333333333333333333333333333",
	}

	share0, share1 := fixtureShare(t, 0), fixtureShare(t, 1)
	walletKey := fmt.Sprintf("%x", secp256k1.Marshal(share0.PublicKey()))[2:]
	writeShare(t, filepath.Join(tbtc, "current", walletKey), "secret", share0, 1, group)
	writeShare(t, filepath.Join(tbtc, "archive", walletKey), "secret", share1, 2, group)

	// Snapshot copies and unrelated files are ignored.
	if err := os.MkdirAll(filepath.Join(tbtc, "snapshot"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tbtc, "current", walletKey, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	before := snapshotTree(t, root)

	for _, path := range []string{root, filepath.Join(root, "keystore"), tbtc} {
		shares, failures, err := keystore.Load(path, "secret")
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(failures) != 0 {
			t.Fatalf("unexpected failures: %v", failures)
		}
		if len(shares) != 2 {
			t.Fatalf("got %d shares, want 2", len(shares))
		}
		if shares[0].MemberIndex != 1 || shares[0].Archived || shares[1].MemberIndex != 2 || !shares[1].Archived {
			t.Fatalf("unexpected shares: %+v %+v", shares[0], shares[1])
		}
		if shares[1].SigningGroup[1].String() != group[1] {
			t.Fatalf("signing group not decoded")
		}
	}

	if _, _, err := keystore.Load(root, "wrong"); err == nil {
		t.Fatal("expected an error with the wrong password")
	}

	if after := snapshotTree(t, root); after != before {
		t.Fatal("Load modified the storage directory")
	}
}

func snapshotTree(t *testing.T, root string) string {
	t.Helper()
	var out string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		out += fmt.Sprintf("%s %d %v\n", path, info.Size(), info.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
