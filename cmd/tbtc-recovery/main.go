// Command tbtc-recovery recovers BTC left in closed tBTC v2 wallets by
// having the wallets' original signers run one coordinated tECDSA signing
// session. See README.md for the procedure.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ipfs/go-log/v2"
	"golang.org/x/term"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/btctx"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/esplora"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/ethchain"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/identity"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/keystore"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/plan"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/session"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/verify"
)

const (
	operatorPasswordEnv = "KEEP_ETHEREUM_PASSWORD"
	relayPasswordEnv    = "RECOVERY_RELAY_PASSWORD"
)

var logger = log.Logger("tbtc-recovery")

const usage = `tbtc-recovery: recover BTC left in closed tBTC v2 wallets.

Coordinator commands:
  relay-key   create the relay's network identity
  plan        build the recovery manifest from Ethereum and Bitcoin data
  relay       run the session relay and collect signatures
  assemble    combine signatures into the final transaction

Operator commands:
  inspect     list the wallet key shares in a keep-client storage directory
  verify      check a manifest against Ethereum and Bitcoin
  sign        take part in the signing session

Run 'tbtc-recovery <command> -h' for a command's flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	commands := map[string]func(context.Context, []string) error{
		"relay-key": runRelayKey,
		"plan":      runPlan,
		"relay":     runRelay,
		"assemble":  runAssemble,
		"inspect":   runInspect,
		"verify":    runVerify,
		"sign":      runSign,
	}
	command, ok := commands[os.Args[1]]
	if !ok {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := command(ctx, os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func setupLogging(level string) {
	log.SetupLogging(log.Config{Format: log.ColorizedOutput, Stderr: true, Level: log.LevelWarn})
	_ = log.SetLogLevel("tbtc-recovery", level)
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func readPassword(envVar, prompt string) (string, error) {
	if value := os.Getenv(envVar); value != "" {
		return value, nil
	}
	fmt.Fprint(os.Stderr, prompt)
	raw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("cannot read password (set %s instead): %w", envVar, err)
	}
	return string(raw), nil
}

func confirm(prompt string) bool {
	fmt.Fprintf(os.Stderr, "%s Type 'yes' to continue: ", prompt)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(line) == "yes"
}

// loadManifest loads and validates a manifest and, if expected is set,
// checks its hash.
func loadManifest(path, expected string) (*manifest.Manifest, string, error) {
	m, hash, err := manifest.Load(path)
	if err != nil {
		return nil, "", err
	}
	if expected != "" && !strings.EqualFold(strings.TrimPrefix(expected, "0x"), hash) {
		return nil, "", fmt.Errorf(
			"manifest hash is %s, not the expected %s; do not continue until everyone holds the same file",
			hash, expected,
		)
	}
	if err := m.Validate(); err != nil {
		return nil, "", fmt.Errorf("manifest: %w", err)
	}
	return m, hash, nil
}

func btcAmount(sats int64) string {
	return fmt.Sprintf("%d sats (%.8f BTC)", sats, float64(sats)/1e8)
}

// --- relay-key ---

func runRelayKey(_ context.Context, args []string) error {
	flags := flag.NewFlagSet("relay-key", flag.ExitOnError)
	out := flags.String("out", "relay-key.json", "where to write the encrypted key file")
	_ = flags.Parse(args)

	password, err := readPassword(relayPasswordEnv, "New relay key password: ")
	if err != nil {
		return err
	}
	if os.Getenv(relayPasswordEnv) == "" {
		again, err := readPassword(relayPasswordEnv, "Repeat password: ")
		if err != nil {
			return err
		}
		if again != password {
			return fmt.Errorf("passwords differ")
		}
	}

	op, err := identity.GenerateKeyFile(*out, password)
	if err != nil {
		return err
	}
	peerID, err := identity.PeerID(op.PublicKey)
	if err != nil {
		return err
	}
	fmt.Printf("relay key written to %s\n", *out)
	fmt.Printf("relay operator address: %s\n", op.Address)
	fmt.Printf("relay peer ID:          %s\n", peerID)
	fmt.Printf("relay multiaddr:        /ip4/<public IP>/tcp/<port>/p2p/%s\n", peerID)
	return nil
}

// --- plan ---

func runPlan(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("plan", flag.ExitOnError)
	ethRPC := flags.String("eth-rpc", "", "Ethereum mainnet JSON-RPC URL (required)")
	esploraURL := flags.String("esplora", esplora.MainnetURL, "Esplora API URL")
	fromBlock := flags.Uint64("from-block", ethchain.MainnetFromBlock, "first block to scan for events")
	participantsFile := flags.String("participants", "", "file with one committed operator address per line (required)")
	destination := flags.String("destination", "", "destination Bitcoin address")
	depositor := flags.String("deposit-depositor", "", "tBTC deposit: Ethereum address that will reveal the deposit")
	depositWallet := flags.String("deposit-wallet", "", "tBTC deposit: public key hash of the Live wallet to deposit to")
	depositRefund := flags.String("deposit-refund-pkh", "", "tBTC deposit: refund public key hash")
	depositLocktime := flags.Int64("deposit-refund-locktime", 0, "tBTC deposit: refund locktime, Unix seconds (default now + 270 days)")
	feeRate := flags.Int64("fee-rate", 0, "fee rate in sat/vB (required)")
	minInput := flags.Int64("min-input-value", 10_000, "leave out UTXOs worth less than this many sats")
	threshold := flags.Int("honest-threshold", 51, "minimum signing members per wallet")
	targetSigners := flags.Int("target-signers", 51, "per wallet, use the fewest committed operators whose members reach this many (0 = all)")
	var relays, relayOperators, wallets stringList
	flags.Var(&relays, "relay", "relay multiaddr (repeatable)")
	flags.Var(&relayOperators, "relay-operator", "relay operator address, one per --relay (repeatable)")
	flags.Var(&wallets, "wallet", "only include this wallet public key hash (repeatable)")
	start := flags.String("start", "", "session start time, RFC 3339 (required)")
	announceSeconds := flags.Int("announce-seconds", 60, "readiness window per attempt")
	signingSeconds := flags.Int("signing-seconds", 240, "signing window per attempt")
	maxAttempts := flags.Int("max-attempts", 3, "rounds over all inputs; each input gets one attempt per round")
	description := flags.String("description", "", "free-text description")
	out := flags.String("out", "manifest.json", "where to write the manifest")
	logLevel := flags.String("log-level", "info", "log level")
	_ = flags.Parse(args)
	setupLogging(*logLevel)

	if *ethRPC == "" || *participantsFile == "" || *feeRate <= 0 || *start == "" {
		flags.Usage()
		return fmt.Errorf("--eth-rpc, --participants, --fee-rate and --start are required")
	}
	startTime, err := time.Parse(time.RFC3339, *start)
	if err != nil {
		return fmt.Errorf("--start: %w", err)
	}
	participants, err := readAddressFile(*participantsFile)
	if err != nil {
		return err
	}

	options := plan.Options{
		Description:        *description,
		FromBlock:          *fromBlock,
		Participants:       participants,
		DestinationAddress: *destination,
		FeeRate:            *feeRate,
		MinInputValue:      *minInput,
		HonestThreshold:    *threshold,
		TargetSigners:      *targetSigners,
		Wallets:            wallets,
		Session: manifest.Session{
			StartTime:       startTime.Unix(),
			AnnounceSeconds: *announceSeconds,
			SigningSeconds:  *signingSeconds,
			MaxAttempts:     *maxAttempts,
			Relays:          relays,
			RelayOperators:  relayOperators,
		},
	}
	if *depositor != "" || *depositWallet != "" {
		deposit, err := depositParameters(*depositor, *depositWallet, *depositRefund, *depositLocktime)
		if err != nil {
			return err
		}
		options.Deposit = deposit
	}

	eth, err := ethchain.Dial(ctx, *ethRPC)
	if err != nil {
		return err
	}
	logger.Infof("scanning Ethereum from block %d; this can take a few minutes", *fromBlock)
	m, report, err := plan.Build(ctx, eth, esplora.New(*esploraURL), options)
	if report != nil {
		fmt.Printf("closed wallets found: %d, included: %d, skipped: %d\n",
			report.ClosedWallets, report.Included, len(report.Skipped))
		for _, skipped := range report.Skipped {
			fmt.Printf("  skipped %s (%s): %s\n", skipped.PublicKeyHash, btcAmount(skipped.Value), skipped.Reason)
		}
		fmt.Printf("dust and unconfirmed outputs left out: %s\n", btcAmount(report.Dust))
	}
	if err != nil {
		return err
	}

	hash, err := manifest.Write(*out, m)
	if err != nil {
		return err
	}
	fmt.Printf("inputs: %d, total %s\n", len(m.Inputs), btcAmount(m.TotalInputValue()))
	fmt.Printf("fee: %s at %d sat/vB\n", btcAmount(m.Fee), m.FeeRate)
	fmt.Printf("output: %s to %s\n", btcAmount(m.Output.Value), m.Output.Address)
	fmt.Printf("manifest written to %s\nmanifest SHA-256: %s\n", *out, hash)
	return nil
}

func depositParameters(depositor, wallet, refund string, locktime int64) (*manifest.Deposit, error) {
	if !common.IsHexAddress(depositor) || wallet == "" || refund == "" {
		return nil, fmt.Errorf("a tBTC deposit needs --deposit-depositor, --deposit-wallet and --deposit-refund-pkh")
	}
	if locktime == 0 {
		locktime = time.Now().Add(270 * 24 * time.Hour).Unix()
	}
	blinding := make([]byte, 8)
	if _, err := rand.Read(blinding); err != nil {
		return nil, err
	}
	lock := []byte{byte(locktime), byte(locktime >> 8), byte(locktime >> 16), byte(locktime >> 24)}
	return &manifest.Deposit{
		Depositor:           common.HexToAddress(depositor).Hex(),
		BlindingFactor:      "0x" + hex.EncodeToString(blinding),
		WalletPublicKeyHash: wallet,
		RefundPublicKeyHash: refund,
		RefundLocktime:      "0x" + hex.EncodeToString(lock),
	}, nil
}

func readAddressFile(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var addresses []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		if !common.IsHexAddress(line) {
			return nil, fmt.Errorf("%s: invalid address %q", path, line)
		}
		addresses = append(addresses, line)
	}
	return addresses, scanner.Err()
}

// --- inspect ---

func runInspect(_ context.Context, args []string) error {
	flags := flag.NewFlagSet("inspect", flag.ExitOnError)
	storage := flags.String("storage", "", "keep-client storage directory, or a copy of it (required)")
	manifestPath := flags.String("manifest", "", "optional manifest to compare against")
	_ = flags.Parse(args)
	setupLogging("warn")

	if *storage == "" {
		flags.Usage()
		return fmt.Errorf("--storage is required")
	}
	password, err := readPassword(operatorPasswordEnv, "Operator key file password: ")
	if err != nil {
		return err
	}
	shares, failures, err := keystore.Load(*storage, password)
	for _, failure := range failures {
		fmt.Fprintf(os.Stderr, "warning: %v\n", failure)
	}
	if err != nil {
		return err
	}

	var m *manifest.Manifest
	if *manifestPath != "" {
		var hash string
		m, hash, err = loadManifest(*manifestPath, "")
		if err != nil {
			return err
		}
		fmt.Printf("manifest SHA-256: %s\n", hash)
	}

	byWallet := make(map[string][]*keystore.Share)
	var order []string
	for _, share := range shares {
		pkh := share.PublicKeyHashHex()
		if _, ok := byWallet[pkh]; !ok {
			order = append(order, pkh)
		}
		byWallet[pkh] = append(byWallet[pkh], share)
	}

	fmt.Printf("%d share(s) for %d wallet(s)\n", len(shares), len(order))
	for _, pkh := range order {
		group := byWallet[pkh]
		var members []string
		operators := make(map[string]bool)
		archived := 0
		for _, share := range group {
			members = append(members, fmt.Sprint(share.MemberIndex))
			operators[share.SigningGroup[share.MemberIndex-1].String()] = true
			if share.Archived {
				archived++
			}
		}
		var operatorList []string
		for operator := range operators {
			operatorList = append(operatorList, operator)
		}
		sort.Strings(operatorList)

		status := ""
		if m != nil {
			if wallet, ok := m.WalletByHash(pkh); ok {
				signing := 0
				for _, share := range group {
					for _, index := range wallet.SigningMembers {
						if int(share.MemberIndex) == index {
							signing++
						}
					}
				}
				status = fmt.Sprintf(" — in manifest, %d of these member(s) sign", signing)
			} else {
				status = " — not in manifest"
			}
		}
		fmt.Printf("  %s: members %s (archived: %d) operator %s%s\n",
			pkh, strings.Join(members, ","), archived, strings.Join(operatorList, ","), status)
	}
	return nil
}

// --- verify ---

func runVerify(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("verify", flag.ExitOnError)
	manifestPath := flags.String("manifest", "manifest.json", "manifest file")
	ethRPC := flags.String("eth-rpc", "", "your Ethereum mainnet JSON-RPC URL (required)")
	esploraURL := flags.String("esplora", esplora.MainnetURL, "your Esplora API URL")
	_ = flags.Parse(args)
	setupLogging("warn")

	if *ethRPC == "" {
		flags.Usage()
		return fmt.Errorf("--eth-rpc is required")
	}
	m, hash, err := loadManifest(*manifestPath, "")
	if err != nil {
		return err
	}
	eth, err := ethchain.Dial(ctx, *ethRPC)
	if err != nil {
		return err
	}
	report, err := verify.Check(ctx, m, hash, eth, esplora.New(*esploraURL))
	if err != nil {
		return err
	}
	printReport(m, report)
	return nil
}

func printReport(m *manifest.Manifest, report *verify.Report) {
	fmt.Printf("manifest SHA-256: %s\n", report.Hash)
	if m.Description != "" {
		fmt.Printf("description: %s\n", m.Description)
	}
	fmt.Printf("wallets: %d (all Closed on the Bridge)\n", report.Wallets)
	fmt.Printf("inputs: %d, total %s (all confirmed and unspent)\n", report.Inputs, btcAmount(report.Total))
	fmt.Printf("fee: %s (about %.1f sat/vB)\n", btcAmount(report.Fee), report.FeeRate)
	fmt.Printf("output: %s to %s\n", btcAmount(report.OutputValue), report.OutputAddress)
	if m.Output.Deposit != nil {
		d := m.Output.Deposit
		fmt.Printf("  tBTC deposit: depositor %s, target wallet %s (Live), refund %s after locktime %s\n",
			d.Depositor, d.WalletPublicKeyHash, d.RefundPublicKeyHash, d.RefundLocktime)
	}
	round := time.Duration(int64(len(m.Inputs))*m.Session.SlotSeconds()) * time.Second
	fmt.Printf("session: starts %s; one %ds slot per input (%ds announce + %ds signing), %s per round, up to %d rounds\n",
		time.Unix(m.Session.StartTime, 0).UTC().Format(time.RFC3339), m.Session.SlotSeconds(),
		m.Session.AnnounceSeconds, m.Session.SigningSeconds, round, m.Session.MaxAttempts)
	for _, warning := range report.Warnings {
		fmt.Printf("WARNING: %s\n", warning)
	}
}

// --- relay ---

func runRelay(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("relay", flag.ExitOnError)
	manifestPath := flags.String("manifest", "manifest.json", "manifest file")
	expectHash := flags.String("expect-hash", "", "manifest SHA-256 agreed with the participants (required)")
	keyFile := flags.String("key", "relay-key.json", "relay key file from relay-key")
	port := flags.Int("port", 3920, "TCP port to listen on")
	out := flags.String("out", "signatures.json", "where to collect signatures")
	var announced stringList
	flags.Var(&announced, "announce", "multiaddr to announce, e.g. /ip4/1.2.3.4/tcp/3920 (repeatable)")
	logLevel := flags.String("log-level", "info", "log level")
	_ = flags.Parse(args)
	setupLogging(*logLevel)

	if *expectHash == "" {
		return fmt.Errorf("--expect-hash is required")
	}
	m, hash, err := loadManifest(*manifestPath, *expectHash)
	if err != nil {
		return err
	}
	password, err := readPassword(relayPasswordEnv, "Relay key password: ")
	if err != nil {
		return err
	}
	op, err := identity.LoadOperatorKey(*keyFile, password)
	if err != nil {
		return err
	}
	if !containsFold(m.Session.RelayOperators, op.Address.String()) {
		return fmt.Errorf("relay address %s is not in the manifest's relay operators", op.Address)
	}

	unsigned, err := btctx.Build(m)
	if err != nil {
		return err
	}
	sigHashes, err := unsigned.SigHashes()
	if err != nil {
		return err
	}
	store, err := session.OpenResultStore(*out, m, sigHashes)
	if err != nil {
		return err
	}

	provider, err := session.Connect(ctx, m, op, session.NetworkConfig{
		Port: *port, Announced: announced, Relay: true,
	})
	if err != nil {
		return err
	}
	for _, address := range provider.ConnectionManager().AddrStrings() {
		fmt.Printf("relay listening on %s\n", address)
	}

	relay, err := session.NewRelay(ctx, m, hash, provider, store, logger)
	if err != nil {
		return err
	}
	logger.Infof("relay running for manifest %s; %d/%d inputs signed so far", hash, store.Count(), len(m.Inputs))
	relay.Run(ctx)
	return nil
}

// --- sign ---

func runSign(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("sign", flag.ExitOnError)
	manifestPath := flags.String("manifest", "manifest.json", "manifest file")
	expectHash := flags.String("expect-hash", "", "manifest SHA-256 you confirmed with the coordinator (required)")
	keyFile := flags.String("key-file", "", "the node's operator key file (required)")
	storage := flags.String("storage", "", "the node's storage directory, or a copy of it (required)")
	ethRPC := flags.String("eth-rpc", "", "your Ethereum mainnet JSON-RPC URL (required)")
	esploraURL := flags.String("esplora", esplora.MainnetURL, "your Esplora API URL")
	port := flags.Int("port", 3921, "TCP port to listen on")
	out := flags.String("out", "", "where to write signatures (default signatures-<operator>.json)")
	assumeYes := flags.Bool("yes", false, "do not ask for confirmation")
	var announced, peers stringList
	flags.Var(&announced, "announce", "multiaddr to announce (optional; relays forward messages)")
	flags.Var(&peers, "peer", "override the manifest's relays (repeatable)")
	logLevel := flags.String("log-level", "info", "log level")
	_ = flags.Parse(args)
	setupLogging(*logLevel)

	if *expectHash == "" || *keyFile == "" || *storage == "" || *ethRPC == "" {
		flags.Usage()
		return fmt.Errorf("--expect-hash, --key-file, --storage and --eth-rpc are required")
	}
	m, hash, err := loadManifest(*manifestPath, *expectHash)
	if err != nil {
		return err
	}

	password, err := readPassword(operatorPasswordEnv, "Operator key file password: ")
	if err != nil {
		return err
	}
	op, err := identity.LoadOperatorKey(*keyFile, password)
	if err != nil {
		return err
	}
	if !containsFold(m.Participants, op.Address.String()) {
		return fmt.Errorf("operator %s is not a participant in this manifest", op.Address)
	}

	shares, failures, err := keystore.Load(*storage, password)
	for _, failure := range failures {
		fmt.Fprintf(os.Stderr, "warning: %v\n", failure)
	}
	if err != nil {
		return err
	}
	planned, err := session.PlanShares(m, op.Address.String(), shares)
	if err != nil {
		return err
	}
	if err := checkComplete(m, op.Address.String(), planned); err != nil {
		return err
	}
	if len(planned) == 0 {
		fmt.Printf("operator %s is not a signer for any wallet in this manifest; nothing to do\n", op.Address)
		return nil
	}

	eth, err := ethchain.Dial(ctx, *ethRPC)
	if err != nil {
		return err
	}
	report, err := verify.Check(ctx, m, hash, eth, esplora.New(*esploraURL))
	if err != nil {
		return err
	}
	printReport(m, report)

	inputs := 0
	members := 0
	for _, input := range m.Inputs {
		if _, ok := planned[strings.ToLower(input.Wallet)]; ok {
			inputs++
		}
	}
	for _, shares := range planned {
		members += len(shares)
	}
	fmt.Printf("operator %s signs %d input(s) of %d wallet(s) with %d member share(s)\n",
		op.Address, inputs, len(planned), members)

	if !*assumeYes && !confirm("Join the signing session for this manifest?") {
		return fmt.Errorf("cancelled")
	}

	if *out == "" {
		*out = fmt.Sprintf("signatures-%s.json", op.Address)
	}
	store, err := session.OpenResultStore(*out, m, report.SigHashes)
	if err != nil {
		return err
	}

	provider, err := session.Connect(ctx, m, op, session.NetworkConfig{
		Port: *port, Peers: peers, Announced: announced,
	})
	if err != nil {
		return err
	}

	var signingShares []*keystore.Share
	for _, shares := range planned {
		signingShares = append(signingShares, shares...)
	}
	signer, err := session.NewSigner(ctx, session.SignerConfig{
		Manifest:     m,
		ManifestHash: hash,
		Provider:     provider,
		Operator:     op,
		Shares:       signingShares,
		Store:        store,
		Logger:       logger,
	})
	if err != nil {
		return err
	}

	start := time.Unix(m.Session.StartTime, 0)
	if wait := time.Until(start); wait > 0 {
		logger.Infof("session starts at %s (in %s); keep this running", start.UTC().Format(time.RFC3339), wait.Round(time.Second))
	}
	if err := signer.Run(ctx); err != nil {
		return err
	}
	fmt.Printf("done: signatures written to %s\n", *out)
	return nil
}

// checkComplete fails if the manifest expects this operator to sign with a
// member whose share was not found in the storage directory.
func checkComplete(m *manifest.Manifest, operator string, planned map[string][]*keystore.Share) error {
	var missing []string
	for _, wallet := range m.Wallets {
		have := make(map[int]bool)
		for _, share := range planned[strings.ToLower(wallet.PublicKeyHash)] {
			have[int(share.MemberIndex)] = true
		}
		for _, index := range wallet.SigningMembers {
			if strings.EqualFold(wallet.SigningGroup[index-1], operator) && !have[index] {
				missing = append(missing, fmt.Sprintf("%s member %d", wallet.PublicKeyHash, index))
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf(
			"the manifest expects shares this storage does not have (%s); "+
				"check --storage, or ask the coordinator to re-plan without them",
			strings.Join(missing, "; "),
		)
	}
	return nil
}

// --- assemble ---

func runAssemble(_ context.Context, args []string) error {
	flags := flag.NewFlagSet("assemble", flag.ExitOnError)
	manifestPath := flags.String("manifest", "manifest.json", "manifest file")
	expectHash := flags.String("expect-hash", "", "manifest SHA-256 (required)")
	out := flags.String("out", "recovery-tx.hex", "where to write the signed transaction")
	var files stringList
	flags.Var(&files, "signatures", "signature file (repeatable)")
	_ = flags.Parse(args)
	setupLogging("warn")

	if *expectHash == "" || len(files) == 0 {
		flags.Usage()
		return fmt.Errorf("--expect-hash and at least one --signatures file are required")
	}
	m, _, err := loadManifest(*manifestPath, *expectHash)
	if err != nil {
		return err
	}
	unsigned, err := btctx.Build(m)
	if err != nil {
		return err
	}
	sigHashes, err := unsigned.SigHashes()
	if err != nil {
		return err
	}
	results, err := session.LoadResults(files, m, sigHashes)
	if err != nil {
		return err
	}

	var missing []string
	signatures := make([]btctx.Signature, len(m.Inputs))
	publicKeys := make([][]byte, len(m.Inputs))
	for i, input := range m.Inputs {
		result, ok := results[i]
		if !ok {
			missing = append(missing, fmt.Sprint(i))
			continue
		}
		signatures[i], err = result.Signature()
		if err != nil {
			return err
		}
		wallet, _ := m.WalletByHash(input.Wallet)
		publicKeys[i], err = manifest.CompressedPublicKey(wallet.PublicKey)
		if err != nil {
			return err
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("no signature yet for inputs %s", strings.Join(missing, ","))
	}

	tx, err := unsigned.Assemble(signatures, publicKeys)
	if err != nil {
		return err
	}
	raw, err := btctx.Serialize(tx)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(hex.EncodeToString(raw)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("transaction %s verified against every input's script\n", tx.TxHash())
	fmt.Printf("size %d bytes, fee %s; written to %s\n", len(raw), btcAmount(m.Fee), *out)
	fmt.Println("broadcast it with your own node or an Esplora/mempool.space 'push transaction' page")
	return nil
}

func containsFold(values []string, value string) bool {
	for _, v := range values {
		if strings.EqualFold(v, value) {
			return true
		}
	}
	return false
}
