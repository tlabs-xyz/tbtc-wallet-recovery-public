package session

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/ipfs/go-log/v2"

	"github.com/keep-network/keep-core/pkg/net"
	"github.com/keep-network/keep-core/pkg/protocol/announcer"
	"github.com/keep-network/keep-core/pkg/protocol/group"
	"github.com/keep-network/keep-core/pkg/tecdsa/signing"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/btctx"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/identity"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/keystore"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
)

const (
	announceProtocolID = "tbtc-recovery-signing"

	// joinGrace lets a participant join the slot that has just started
	// instead of waiting for the next one.
	joinGrace = 3 * time.Second

	// resultPublishTime is how long a finished signature is re-sent on the
	// results channel.
	resultPublishTime = 2 * time.Minute
)

// SignerConfig configures a participant's signing run.
type SignerConfig struct {
	Manifest     *manifest.Manifest
	ManifestHash string
	Provider     net.Provider
	Operator     *identity.Operator
	Shares       []*keystore.Share
	Store        *ResultStore
	Logger       log.StandardLogger

	// Now returns the current time. Tests override it.
	Now func() time.Time
}

// Signer takes part in signing every manifest input whose wallet it holds
// signing shares for.
type Signer struct {
	config    SignerConfig
	sigHashes [][]byte
	wallets   map[string]*walletSession
	results   net.BroadcastChannel
}

type walletSession struct {
	wallet    *manifest.Wallet
	publicKey *btcec.PublicKey
	channel   net.BroadcastChannel
	validator *group.MembershipValidator
	shares    []*keystore.Share
	signing   map[group.MemberIndex]bool
	excluded  []group.MemberIndex
}

// NewSigner checks the operator's shares against the manifest and opens the
// broadcast channels for every wallet the operator signs for.
func NewSigner(ctx context.Context, config SignerConfig) (*Signer, error) {
	if config.Now == nil {
		config.Now = time.Now
	}
	m := config.Manifest

	unsigned, err := btctx.Build(m)
	if err != nil {
		return nil, err
	}
	sigHashes, err := unsigned.SigHashes()
	if err != nil {
		return nil, err
	}

	s := &Signer{
		config:    config,
		sigHashes: sigHashes,
		wallets:   make(map[string]*walletSession),
	}

	planned, err := PlanShares(m, config.Operator.Address.String(), config.Shares)
	if err != nil {
		return nil, err
	}

	for pkh, shares := range planned {
		wallet, _ := m.WalletByHash(pkh)
		ws, err := s.openWallet(ctx, wallet, shares)
		if err != nil {
			return nil, err
		}
		s.wallets[pkh] = ws
	}

	s.results, err = config.Provider.BroadcastChannelFor(ResultsChannelName(config.ManifestHash))
	if err != nil {
		return nil, err
	}
	s.results.SetUnmarshaler(func() net.TaggedUnmarshaler { return &resultMessage{} })
	allowlist := NewAllowlist(append(append([]string{}, m.Participants...), m.Session.RelayOperators...))
	if err := s.results.SetFilter(allowlist.IsAllowed); err != nil {
		return nil, err
	}
	s.results.Recv(ctx, func(message net.Message) {
		rm, ok := message.Payload().(*resultMessage)
		if !ok {
			return
		}
		if added, err := config.Store.Add(rm.Result); err != nil {
			config.Logger.Warnf("ignoring invalid signature from the network: %v", err)
		} else if added {
			config.Logger.Infof("received signature for input %d from the network", rm.Input)
		}
	})

	return s, nil
}

// PlanShares returns, by wallet public key hash, the shares the operator
// signs with under the manifest. It fails if a share does not match the
// manifest or does not belong to the operator.
func PlanShares(
	m *manifest.Manifest,
	operatorAddress string,
	shares []*keystore.Share,
) (map[string][]*keystore.Share, error) {
	planned := make(map[string][]*keystore.Share)

	for _, share := range shares {
		wallet, ok := m.WalletByHash(share.PublicKeyHashHex())
		if !ok {
			continue
		}
		pkh := strings.ToLower(wallet.PublicKeyHash)

		if !strings.EqualFold(keystore.UncompressedHex(share.WalletPublicKey), wallet.PublicKey) {
			return nil, fmt.Errorf("wallet %s: share public key differs from the manifest", pkh)
		}
		if len(share.SigningGroup) != len(wallet.SigningGroup) {
			return nil, fmt.Errorf(
				"wallet %s: share has a %d-member group, manifest has %d",
				pkh, len(share.SigningGroup), len(wallet.SigningGroup),
			)
		}
		for i := range wallet.SigningGroup {
			if !strings.EqualFold(share.SigningGroup[i].String(), wallet.SigningGroup[i]) {
				return nil, fmt.Errorf(
					"wallet %s: member %d is %s in the share but %s in the manifest",
					pkh, i+1, share.SigningGroup[i], wallet.SigningGroup[i],
				)
			}
		}

		member := int(share.MemberIndex)
		if !strings.EqualFold(wallet.SigningGroup[member-1], operatorAddress) {
			return nil, fmt.Errorf(
				"wallet %s: member %d belongs to %s, not to the loaded operator %s; "+
					"use the operator key file of the node that holds this storage",
				pkh, member, wallet.SigningGroup[member-1], operatorAddress,
			)
		}

		if containsInt(wallet.SigningMembers, member) {
			planned[pkh] = append(planned[pkh], share)
		}
	}

	for pkh := range planned {
		sort.Slice(planned[pkh], func(i, j int) bool {
			return planned[pkh][i].MemberIndex < planned[pkh][j].MemberIndex
		})
	}
	return planned, nil
}

func (s *Signer) openWallet(
	ctx context.Context,
	wallet *manifest.Wallet,
	shares []*keystore.Share,
) (*walletSession, error) {
	compressed, err := manifest.CompressedPublicKey(wallet.PublicKey)
	if err != nil {
		return nil, err
	}
	publicKey, err := btcec.ParsePubKey(compressed)
	if err != nil {
		return nil, err
	}

	channel, err := s.config.Provider.BroadcastChannelFor(
		WalletChannelName(s.config.ManifestHash, wallet.PublicKeyHash),
	)
	if err != nil {
		return nil, err
	}
	signing.RegisterUnmarshallers(channel)
	announcer.RegisterUnmarshaller(channel)

	validator := group.NewMembershipValidator(
		s.config.Logger,
		checksummed(wallet.SigningGroup),
		identity.Addressing{},
	)
	if err := channel.SetFilter(validator.IsInGroup); err != nil {
		return nil, err
	}

	signingSet := make(map[group.MemberIndex]bool)
	for _, index := range wallet.SigningMembers {
		signingSet[group.MemberIndex(index)] = true
	}
	var excluded []group.MemberIndex
	for i := 1; i <= len(wallet.SigningGroup); i++ {
		if !signingSet[group.MemberIndex(i)] {
			excluded = append(excluded, group.MemberIndex(i))
		}
	}

	return &walletSession{
		wallet:    wallet,
		publicKey: publicKey,
		channel:   channel,
		validator: validator,
		shares:    shares,
		signing:   signingSet,
		excluded:  excluded,
	}, nil
}

// Run takes part in every slot assigned to an input the operator signs for,
// until each such input has a signature or the schedule ends.
//
// The schedule is fixed by the manifest so that participants agree on it
// without talking: slot s (counted from the session start) belongs to input
// s mod len(inputs). Each pass over the inputs is one round, and every input
// gets one attempt per round, up to MaxAttempts rounds. A slot whose input
// is already signed is left idle.
func (s *Signer) Run(ctx context.Context) error {
	m := s.config.Manifest
	logger := s.config.Logger
	inputs := int64(len(m.Inputs))

	var mine []int
	for i, input := range m.Inputs {
		if _, ok := s.wallets[strings.ToLower(input.Wallet)]; ok {
			mine = append(mine, i)
		}
	}

	slot, slotStart := NextSlot(m.Session, s.config.Now())
	slotLength := time.Duration(m.Session.SlotSeconds()) * time.Second

	for ; slot/inputs < int64(m.Session.MaxAttempts); slot, slotStart = slot+1, slotStart.Add(slotLength) {
		if s.unsigned(mine) == 0 {
			break
		}

		inputIndex := int(slot % inputs)
		ws, ok := s.wallets[strings.ToLower(m.Inputs[inputIndex].Wallet)]
		if !ok {
			continue
		}
		if _, done := s.config.Store.Get(inputIndex); done {
			continue
		}

		if err := sleepUntil(ctx, s.config.Now, slotStart); err != nil {
			return err
		}
		if _, done := s.config.Store.Get(inputIndex); done {
			continue
		}

		attempt := slot/inputs + 1
		result, err := s.attempt(ctx, inputIndex, ws, slot, slotStart)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			logger.Warnf("input %d attempt %d (slot %d): %v", inputIndex, attempt, slot, err)
			continue
		}

		if _, err := s.config.Store.Add(result); err != nil {
			return fmt.Errorf("input %d: cannot store signature: %w", inputIndex, err)
		}
		s.publish(ctx, result)
		logger.Infof(
			"input %d signed (%d of this operator's %d inputs remain; %d/%d inputs signed overall)",
			inputIndex, s.unsigned(mine), len(mine), s.config.Store.Count(), len(m.Inputs),
		)
	}

	var failed []int
	for _, i := range mine {
		if _, done := s.config.Store.Get(i); !done {
			failed = append(failed, i)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("schedule ended without signatures for inputs %v", failed)
	}
	return nil
}

func (s *Signer) unsigned(inputs []int) int {
	count := 0
	for _, i := range inputs {
		if _, done := s.config.Store.Get(i); !done {
			count++
		}
	}
	return count
}

// attempt runs one slot for one input: the readiness announcement, then, if
// every signing member is ready, the signing protocol.
func (s *Signer) attempt(
	ctx context.Context,
	inputIndex int,
	ws *walletSession,
	slot int64,
	slotStart time.Time,
) (Result, error) {
	m := s.config.Manifest
	sigHash := s.sigHashes[inputIndex]

	sessionID := fmt.Sprintf("%s-%d-%d", s.config.ManifestHash[:16], inputIndex, slot)
	announceEnd := slotStart.Add(time.Duration(m.Session.AnnounceSeconds) * time.Second)
	signingEnd := announceEnd.Add(time.Duration(m.Session.SigningSeconds) * time.Second)

	s.config.Logger.Infof(
		"input %d (slot %d): announcing %d member(s) of wallet %s",
		inputIndex, slot, len(ws.shares), ws.wallet.PublicKeyHash,
	)
	ready, err := s.announce(ctx, ws, sessionID, announceEnd)
	if err != nil {
		return Result{}, err
	}
	if missing := missingMembers(ws.wallet.SigningMembers, ready); len(missing) > 0 {
		return Result{}, fmt.Errorf(
			"%d member(s) not ready, operators %v; next attempt next round",
			len(missing), operatorsOf(ws.wallet, missing),
		)
	}

	signature, err := s.execute(ctx, ws, sessionID, new(big.Int).SetBytes(sigHash), signingEnd)
	if err != nil {
		return Result{}, fmt.Errorf("signing failed: %w", err)
	}
	if !VerifySignature(ws.publicKey, sigHash, signature) {
		return Result{}, fmt.Errorf("signing produced an invalid signature")
	}

	return Result{
		Input:   inputIndex,
		Wallet:  strings.ToLower(ws.wallet.PublicKeyHash),
		SigHash: hex.EncodeToString(sigHash),
		R:       hex.EncodeToString(signature.R.Bytes()),
		S:       hex.EncodeToString(signature.S.Bytes()),
	}, nil
}

// announce runs the readiness announcement for every local member and
// returns the union of members seen ready.
func (s *Signer) announce(
	ctx context.Context,
	ws *walletSession,
	sessionID string,
	deadline time.Time,
) (map[group.MemberIndex]bool, error) {
	announceCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	a := announcer.New(announceProtocolID, ws.channel, ws.validator)

	var (
		mutex sync.Mutex
		wg    sync.WaitGroup
		ready = make(map[group.MemberIndex]bool)
		errs  []error
	)
	for _, share := range ws.shares {
		wg.Add(1)
		go func(member group.MemberIndex) {
			defer wg.Done()
			members, err := a.Announce(announceCtx, member, sessionID)
			mutex.Lock()
			defer mutex.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			for _, index := range members {
				ready[index] = true
			}
		}(share.MemberIndex)
	}
	wg.Wait()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(errs) == len(ws.shares) {
		return nil, fmt.Errorf("announcement failed: %v", errs[0])
	}
	return ready, nil
}

// execute runs keep-core's tECDSA signing for every local member and returns
// the resulting signature. The signing context stays open until the slot
// ends, so other members keep receiving this member's messages.
func (s *Signer) execute(
	ctx context.Context,
	ws *walletSession,
	sessionID string,
	message *big.Int,
	deadline time.Time,
) (btctx.Signature, error) {
	signingCtx, cancel := context.WithDeadline(ctx, deadline)
	go func() {
		<-signingCtx.Done()
		cancel()
	}()

	groupSize := len(ws.wallet.SigningGroup)
	dishonestThreshold := groupSize - s.config.Manifest.HonestThreshold

	type outcome struct {
		result *signing.Result
		err    error
	}
	outcomes := make(chan outcome, len(ws.shares))

	for _, share := range ws.shares {
		go func(share *keystore.Share) {
			result, err := signing.Execute(
				signingCtx,
				s.config.Logger,
				message,
				sessionID,
				share.MemberIndex,
				share.PrivateKeyShare,
				groupSize,
				dishonestThreshold,
				ws.excluded,
				ws.channel,
				ws.validator,
			)
			outcomes <- outcome{result, err}
		}(share)
	}

	var lastErr error
	for range ws.shares {
		o := <-outcomes
		if o.err != nil {
			lastErr = o.err
			continue
		}
		if o.result == nil || o.result.Signature == nil {
			lastErr = fmt.Errorf("signing returned no signature")
			continue
		}
		return btctx.Signature{R: o.result.Signature.R, S: o.result.Signature.S}, nil
	}
	return btctx.Signature{}, lastErr
}

// publish re-sends a finished signature on the results channel for a while.
func (s *Signer) publish(ctx context.Context, result Result) {
	publishCtx, cancel := context.WithTimeout(ctx, resultPublishTime)
	go func() {
		<-publishCtx.Done()
		cancel()
	}()
	if err := s.results.Send(publishCtx, &resultMessage{result}); err != nil {
		s.config.Logger.Warnf("cannot publish signature for input %d: %v", result.Input, err)
	}
}

// NextSlot returns the slot to use at time now and its start time. A slot
// that started less than joinGrace ago is joined; otherwise the next one.
func NextSlot(session manifest.Session, now time.Time) (int64, time.Time) {
	start := time.Unix(session.StartTime, 0)
	length := time.Duration(session.SlotSeconds()) * time.Second
	if !now.After(start) {
		return 0, start
	}
	elapsed := now.Sub(start)
	slot := int64(elapsed / length)
	if elapsed%length > joinGrace {
		slot++
	}
	return slot, start.Add(time.Duration(slot) * length)
}

func sleepUntil(ctx context.Context, now func() time.Time, until time.Time) error {
	wait := until.Sub(now())
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func missingMembers(signing []int, ready map[group.MemberIndex]bool) []int {
	var missing []int
	for _, index := range signing {
		if !ready[group.MemberIndex(index)] {
			missing = append(missing, index)
		}
	}
	return missing
}

func operatorsOf(wallet *manifest.Wallet, members []int) []string {
	seen := make(map[string]bool)
	var operators []string
	for _, index := range members {
		operator := wallet.SigningGroup[index-1]
		if !seen[strings.ToLower(operator)] {
			seen[strings.ToLower(operator)] = true
			operators = append(operators, operator)
		}
	}
	return operators
}

func containsInt(values []int, value int) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
