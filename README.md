# tbtc-wallet-recovery

Recovers BTC left behind in **closed tBTC v2 wallets** by having each
wallet's original signers run one coordinated tECDSA signing session.

## Why there is BTC to recover

When a tBTC wallet is retired, the Bridge moves its funds to other wallets,
unless the wallet's balance is at or below the moving-funds dust threshold
(currently 800,000 sats). In that case the wallet closes with the balance
still in it (`MovingFunds.notifyMovingFundsBelowDust`). As of 16 October 2026,
44 of the 48 closed wallets hold such balances, about 0.122 BTC in total. 35
of them hold at least 10,000 sats each (0.121 BTC together). Only the wallets'
original signers can move this BTC, and the keep-client never signs for a
closed wallet. This tool lets them do it once, deliberately.

## How it works

1. The coordinator builds a **manifest** from chain data. It fixes the closed
   wallets, their coins, a single destination, the fee, which members sign
   for each wallet, and the session schedule.
2. Every operator checks the manifest against their own Ethereum and Bitcoin
   sources, and confirms its SHA-256 hash with the coordinator out of band.
3. At the agreed time, every operator runs `sign` for each of its node
   identities, including retired nodes. Operators connect to a relay run by
   the coordinator and sign the manifest's inputs one at a time with
   keep-core's own tECDSA signing protocol.
4. The coordinator assembles the signatures into one transaction, verifies
   every input against Bitcoin's script rules, and broadcasts it.

The tool reuses keep-core's code (pinned as a git submodule) for key-share
decoding, the signing protocol, readiness announcements and the libp2p
network. It does not reimplement any threshold cryptography.

## Safety properties

- **Closed wallets only.** `verify` and `sign` refuse any manifest with a
  wallet that is not `Closed` on the Bridge. Without this check, a tampered
  manifest could get operators to sign away a live wallet's BTC. Signing for
  a closed wallet cannot be challenged as fraud, because the Bridge only
  accepts fraud challenges for Live, MovingFunds or Closing wallets.
- **One agreed file.** `sign`, `relay` and `assemble` require
  `--expect-hash`. The hash also namespaces every network channel, so
  participants holding different manifests never exchange signing messages.
- **Coins checked on both chains.** Every input must exist on Bitcoin with the
  manifest's script and value, confirmed and unspent. For a tBTC deposit
  destination, the deposit script must match its parameters and the target
  wallet must be Live.
- **Shares stay put.** Key shares are read, never written, moved or sent.
  Only protocol messages leave the machine. `sign` refuses shares that the
  manifest assigns to a different operator than the key file loaded.
- **Closed network.** Each process accepts connections only from the
  manifest's participants and relays. Messages on each wallet's channel are
  accepted only from that wallet's members, using keep-core's membership
  validator.
- **Threshold.** Each wallet needs at least 51 signing members (the
  `honestThreshold` from `EcdsaDkgValidator`, the same rule the
  keep-client applies).
- **Nothing is broadcast by the tool.** `assemble` writes the signed
  transaction to a file, and a person broadcasts it.

## Build

```sh
git clone --recurse-submodules git@github.com:tlabs-xyz/tbtc-wallet-recovery.git
cd tbtc-wallet-recovery
go build -o tbtc-recovery ./cmd/tbtc-recovery
go test ./...          # includes a ~2 minute end-to-end signing test
```

Go 1.24 or later, with the `toolchain go1.26.10` line in `go.mod` selecting
the compiler (the `go` command downloads it if it is missing). If you cloned
without submodules, run
`git submodule update --init`. The submodule is shallow; if git cannot find
the pinned commit, fetch it directly with
`git -C third_party/keep-core fetch --depth 1 origin b6964c86bc79085fd85126e6fc886869eca55c82`
followed by `git submodule update`. keep-core is pinned at `b6964c86b`, the latest
public commit (7 October 2026). The share file format did not change in
v2.7.0, so storage written by v2.7.0 nodes is read as is.

## Roles and what each needs

**Coordinator (tLabs):**
- a host with a public IP and an open TCP port for the relay
- an Ethereum RPC endpoint that serves historical logs for `plan` (for
  example `https://rpc.mevblocker.io`; publicnode refuses archive queries)
- an Esplora endpoint (`https://blockstream.info/api` worked well in testing)

**Each operator, for every node identity it ever ran** (Staked and P2P:
include retired nodes):
- the node's storage directory, or a copy of it (`keystore/` is what
  matters; closed wallets are under `keystore/tbtc/archive/`)
- the node's operator key file and its password (the same password decrypts
  the key shares)
- an Ethereum mainnet RPC endpoint; `verify` and `sign` only use `eth_call`
  and `eth_chainId`
- optionally your own Esplora instance; the default is mempool.space
- an accurate clock (NTP). Attempts run in fixed wall-clock slots.
- outbound TCP access to the relay. No inbound port is needed.

## Procedure

### 1. Preserve key material (now)

Operators must keep the storage directories of every tBTC node they ran,
retired nodes included, until the recovery is complete. Losing the shares of
operators who hold many seats makes some wallets unrecoverable.

### 2. Operators: see what you hold

```sh
export KEEP_ETHEREUM_PASSWORD=...          # or enter it at the prompt
./tbtc-recovery inspect --storage /path/to/storage
```

This lists each wallet (by public key hash) you hold shares for, the member
indexes, and the operator address they belong to. Send the coordinator the
operator addresses you can sign for.

### 3. Coordinator: plan

```sh
export RECOVERY_RELAY_PASSWORD=...
./tbtc-recovery relay-key --out relay-key.json     # prints address and peer ID

./tbtc-recovery plan \
  --eth-rpc https://rpc.mevblocker.io \
  --esplora https://blockstream.info/api \
  --participants committed-operators.txt \
  --destination bc1q...                    \  # or the --deposit-* flags below
  --fee-rate 3 \
  --start 2026-11-03T15:00:00Z \
  --relay /ip4/<relay IP>/tcp/3920/p2p/<relay peer ID> \
  --relay-operator <relay address> \
  --description "Closed-wallet recovery, November 2026" \
  --out manifest.json
```

- `committed-operators.txt` has one operator address per line.
- By default each wallet uses the fewest committed operators that reach 51
  members (`--target-signers 51`). Everyone selected for a wallet must be
  online in the same slot, so smaller sets stall less. Use
  `--target-signers 0` to use every committed member.
- Wallets that cannot reach 51 committed members are listed as skipped,
  with the reason.
- UTXOs under `--min-input-value` (10,000 sats by default) are left out,
  because they cost more to spend than they hold.

**Destination.** Either a plain `--destination` address, or a tBTC deposit
that mints tBTC back against the recovered BTC:

```sh
  --deposit-depositor 0x...       # the account that will call Bridge.revealDeposit
  --deposit-wallet 0x...          # public key hash of a Live wallet
  --deposit-refund-pkh 0x...      # refund key hash if the deposit is never revealed
  --deposit-refund-locktime ...   # Unix time, default now + 270 days
```

The Bridge sets the depositor to `msg.sender` of `revealDeposit`, so the
depositor must be the account (for example a Safe) that submits the reveal
after the transaction confirms. The combined amount clears the 0.01 BTC
deposit minimum, which a single wallet's leftover does not.

Send `manifest.json` and its SHA-256 to every operator.

### 4. Operators: verify

```sh
./tbtc-recovery verify --manifest manifest.json --eth-rpc <your RPC> [--esplora <your Esplora>]
./tbtc-recovery inspect --storage /path/to/storage --manifest manifest.json
```

Confirm the hash, the destination and the total with the coordinator over a
second channel.

### 5. Coordinator: run the relay

```sh
./tbtc-recovery relay --manifest manifest.json --expect-hash <hash> \
  --key relay-key.json --port 3920 --announce /ip4/<relay IP>/tcp/3920 \
  --out signatures.json
```

The relay forwards protocol messages and collects verified signatures into
`signatures.json`. It holds no key shares.

### 6. Operators: sign

Start this before the session start time, once per node identity. Each
process needs its own `--port` and `--out`.

```sh
./tbtc-recovery sign --manifest manifest.json --expect-hash <hash> \
  --key-file /path/to/operator-key.json --storage /path/to/storage \
  --eth-rpc <your RPC> --port 3921
```

`sign` re-runs every `verify` check and shows what it will sign. It asks for
confirmation (skip with `--yes` once you have checked), then signs each input
for which it holds signing members.

The schedule is fixed by the manifest: slot *n* after the start time belongs
to input *n* mod (number of inputs), and has a readiness window
(`announceSeconds`) followed by a signing window (`signingSeconds`). A pass
over all inputs is one round, and every input gets one attempt per round, up
to `maxAttempts` rounds. If a signing member is missing, every process logs
which operators were not ready, and that input is tried again in the next
round. Processes skip slots for inputs they do not sign for, so they can be
started at any time before the session ends. Keep them running until they
print `done`. Finished signatures are written locally and published to the
relay.

With the default windows (60 s + 240 s), one round of 35 inputs takes about
3 hours.

### 7. Coordinator: assemble and broadcast

```sh
./tbtc-recovery assemble --manifest manifest.json --expect-hash <hash> \
  --signatures signatures.json [--signatures signatures-<operator>.json ...] \
  --out recovery-tx.hex
```

`assemble` refuses to write a transaction unless every input verifies under
the Bitcoin script engine. Broadcast `recovery-tx.hex` with your own node or
an Esplora "push transaction" page. For a deposit destination, the depositor
then reveals the deposit on Ethereum.

## If something goes wrong

- **An operator cannot take part:** the coordinator re-plans without them.
  This produces a new manifest and hash, which everyone verifies again. If
  only the signing members changed (same inputs, destination and fee), the
  transaction is unchanged, so signatures already collected still apply:
  keep the existing signature files. If any input changes, every input must
  be signed again, because each signature covers the whole transaction.
  Start with fresh `--out` files, because the old ones will be rejected.
- **"member N belongs to X, not to the loaded operator":** the storage and
  the key file are from different nodes.
- **"the manifest expects shares this storage does not have":** wrong
  storage directory, or the shares are gone; tell the coordinator.
- **An input is spent or a wallet is not Closed:** `verify` and `sign` stop.
  Do not work around it.

## Layout

| Path | Contents |
|---|---|
| `cmd/tbtc-recovery` | command-line tool |
| `internal/manifest` | manifest format, hashing, validation, scripts |
| `internal/plan` | builds a manifest from chain data |
| `internal/verify` | Ethereum and Bitcoin checks run by `verify` and `sign` |
| `internal/keystore` | read-only loader for keep-client share files |
| `internal/session` | network, signing loop, relay, signature store |
| `internal/btctx` | transaction building, signature hashes, assembly |
| `internal/ethchain`, `internal/esplora` | read-only chain clients |
| `internal/identity` | operator keys, addresses, peer IDs |
| `third_party/keep-core` | keep-core, pinned submodule |
