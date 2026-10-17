package session

import (
	"context"
	"time"

	"github.com/ipfs/go-log/v2"

	"github.com/keep-network/keep-core/pkg/net"
	"github.com/keep-network/keep-core/pkg/protocol/announcer"
	"github.com/keep-network/keep-core/pkg/protocol/group"
	"github.com/keep-network/keep-core/pkg/tecdsa/signing"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/identity"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
)

// relayRepublishInterval is how often the relay re-sends the signatures it
// holds, so participants who join late skip inputs that are already done.
const relayRepublishInterval = 30 * time.Second

// Relay subscribes to every wallet channel so it forwards protocol messages
// between participants who cannot reach each other directly, and collects
// finished signatures from the results channel. It holds no key shares and
// cannot sign.
type Relay struct {
	manifest *manifest.Manifest
	hash     string
	provider net.Provider
	store    *ResultStore
	logger   log.StandardLogger
	results  net.BroadcastChannel
}

// NewRelay opens all channels of the session.
func NewRelay(
	ctx context.Context,
	m *manifest.Manifest,
	hash string,
	provider net.Provider,
	store *ResultStore,
	logger log.StandardLogger,
) (*Relay, error) {
	for i := range m.Wallets {
		wallet := &m.Wallets[i]
		channel, err := provider.BroadcastChannelFor(WalletChannelName(hash, wallet.PublicKeyHash))
		if err != nil {
			return nil, err
		}
		signing.RegisterUnmarshallers(channel)
		announcer.RegisterUnmarshaller(channel)
		validator := group.NewMembershipValidator(
			logger,
			checksummed(wallet.SigningGroup),
			identity.Addressing{},
		)
		if err := channel.SetFilter(validator.IsInGroup); err != nil {
			return nil, err
		}
	}

	results, err := provider.BroadcastChannelFor(ResultsChannelName(hash))
	if err != nil {
		return nil, err
	}
	results.SetUnmarshaler(func() net.TaggedUnmarshaler { return &resultMessage{} })
	allowlist := NewAllowlist(append(append([]string{}, m.Participants...), m.Session.RelayOperators...))
	if err := results.SetFilter(allowlist.IsAllowed); err != nil {
		return nil, err
	}

	r := &Relay{
		manifest: m,
		hash:     hash,
		provider: provider,
		store:    store,
		logger:   logger,
		results:  results,
	}

	results.Recv(ctx, func(message net.Message) {
		rm, ok := message.Payload().(*resultMessage)
		if !ok {
			return
		}
		added, err := store.Add(rm.Result)
		if err != nil {
			logger.Warnf("rejected signature for input %d: %v", rm.Input, err)
			return
		}
		if added {
			logger.Infof(
				"collected signature for input %d (%d/%d)",
				rm.Input, store.Count(), len(m.Inputs),
			)
		}
	})

	return r, nil
}

// Run keeps the relay alive until ctx is done, logging connected peers and
// progress, and re-sending collected signatures.
func (r *Relay) Run(ctx context.Context) {
	ticker := time.NewTicker(relayRepublishInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			peers := r.provider.ConnectionManager().ConnectedPeers()
			r.logger.Infof(
				"%d peer(s) connected; %d/%d inputs signed",
				len(peers), r.store.Count(), len(r.manifest.Inputs),
			)
			for _, result := range r.store.All() {
				sendCtx, cancel := context.WithTimeout(ctx, relayRepublishInterval)
				if err := r.results.Send(sendCtx, &resultMessage{result}); err != nil {
					r.logger.Warnf("cannot re-send signature for input %d: %v", result.Input, err)
				}
				go func() {
					<-sendCtx.Done()
					cancel()
				}()
			}
		}
	}
}
