// Package session runs the recovery signing session: an isolated libp2p
// network that only admits the manifest's participants and relays, the
// readiness announcement and tECDSA signing protocols from keep-core, and the
// relay that forwards messages and collects the finished signatures.
package session

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/keep-network/keep-core/pkg/chain"
	"github.com/keep-network/keep-core/pkg/net"
	"github.com/keep-network/keep-core/pkg/net/libp2p"
	"github.com/keep-network/keep-core/pkg/net/retransmission"
	"github.com/keep-network/keep-core/pkg/operator"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/identity"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
)

// RetransmissionTick is how often unacknowledged protocol messages are
// re-sent. keep-client ticks once per Ethereum block (about 12 seconds).
const RetransmissionTick = 5 * time.Second

// NetworkConfig configures the libp2p host.
type NetworkConfig struct {
	Port      int
	Peers     []string // bootstrap peers; defaults to the manifest relays
	Announced []string // addresses to announce, e.g. /ip4/1.2.3.4/tcp/3920
	Relay     bool
}

// Connect starts a libp2p host for the session. The host only accepts
// connections from the manifest's participants and relay identities.
func Connect(
	ctx context.Context,
	m *manifest.Manifest,
	op *identity.Operator,
	config NetworkConfig,
) (net.Provider, error) {
	peers := config.Peers
	if len(peers) == 0 && !config.Relay {
		peers = m.Session.Relays
	}

	return libp2p.Connect(
		ctx,
		libp2p.Config{
			Bootstrap:          config.Relay,
			Peers:              peers,
			Port:               config.Port,
			AnnouncedAddresses: config.Announced,
		},
		op.PrivateKey,
		NewAllowlist(append(append([]string{}, m.Participants...), m.Session.RelayOperators...)),
		retransmission.NewTimeTicker(ctx, RetransmissionTick),
	)
}

// Allowlist is a net.Firewall admitting only the listed addresses.
type Allowlist map[string]bool

// NewAllowlist builds an allowlist from Ethereum addresses.
func NewAllowlist(addresses []string) Allowlist {
	allowlist := make(Allowlist)
	for _, address := range addresses {
		allowlist[strings.ToLower(address)] = true
	}
	return allowlist
}

// Validate implements net.Firewall.
func (a Allowlist) Validate(remotePeerPublicKey *operator.PublicKey) error {
	address, err := identity.AddressOf(remotePeerPublicKey)
	if err != nil {
		return err
	}
	if !a[strings.ToLower(address.String())] {
		return fmt.Errorf("peer %s is not part of the recovery session", address)
	}
	return nil
}

// IsAllowed is a broadcast channel filter with the same rule.
func (a Allowlist) IsAllowed(publicKey *operator.PublicKey) bool {
	return a.Validate(publicKey) == nil
}

// checksummed normalises addresses to the checksummed form keep-core uses
// when it compares operator addresses as strings.
func checksummed(addresses []string) []chain.Address {
	result := make([]chain.Address, len(addresses))
	for i, address := range addresses {
		result[i] = chain.Address(common.HexToAddress(address).Hex())
	}
	return result
}

// WalletChannelName returns the broadcast channel used by one wallet's
// signing group.
func WalletChannelName(hash, walletPublicKeyHash string) string {
	return manifest.ChannelPrefix(hash) + "-" + strings.TrimPrefix(strings.ToLower(walletPublicKeyHash), "0x")
}

// ResultsChannelName returns the channel on which finished signatures are
// published to the relay.
func ResultsChannelName(hash string) string {
	return manifest.ChannelPrefix(hash) + "-results"
}
