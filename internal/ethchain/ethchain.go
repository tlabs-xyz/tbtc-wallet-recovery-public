// Package ethchain reads the tBTC Bridge, the ECDSA WalletRegistry and its
// sortition pool. It only makes read calls; it never sends transactions.
package ethchain

import (
	"context"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// Mainnet contract addresses and deployment blocks.
var (
	MainnetBridge         = common.HexToAddress("0x5e4861a80B55f035D899f66772117F00FA0E8e7B")
	MainnetWalletRegistry = common.HexToAddress("0x46d52E41C2F300BC82217Ce22b920c34995204eb")
)

// MainnetFromBlock is the WalletRegistry deployment block, the earliest block
// any relevant event can be in.
const MainnetFromBlock = 15639521

// WalletState mirrors Wallets.WalletState in the tBTC Bridge.
type WalletState uint8

const (
	StateUnknown WalletState = iota
	StateLive
	StateMovingFunds
	StateClosing
	StateClosed
	StateTerminated
)

func (s WalletState) String() string {
	names := []string{"Unknown", "Live", "MovingFunds", "Closing", "Closed", "Terminated"}
	if int(s) < len(names) {
		return names[s]
	}
	return fmt.Sprintf("State(%d)", s)
}

const contractsABI = `[
 {"type":"function","name":"wallets","stateMutability":"view",
  "inputs":[{"name":"walletPubKeyHash","type":"bytes20"}],
  "outputs":[{"name":"","type":"tuple","components":[
   {"name":"ecdsaWalletID","type":"bytes32"},
   {"name":"mainUtxoHash","type":"bytes32"},
   {"name":"pendingRedemptionsValue","type":"uint64"},
   {"name":"createdAt","type":"uint32"},
   {"name":"movingFundsRequestedAt","type":"uint32"},
   {"name":"closingStartedAt","type":"uint32"},
   {"name":"pendingMovedFundsSweepRequestsCount","type":"uint32"},
   {"name":"state","type":"uint8"},
   {"name":"movingFundsTargetWalletsCommitmentHash","type":"bytes32"}]}]},
 {"type":"function","name":"sortitionPool","stateMutability":"view",
  "inputs":[],"outputs":[{"name":"","type":"address"}]},
 {"type":"function","name":"getIDOperators","stateMutability":"view",
  "inputs":[{"name":"ids","type":"uint32[]"}],
  "outputs":[{"name":"","type":"address[]"}]},
 {"type":"event","name":"DkgResultSubmitted","inputs":[
  {"name":"resultHash","type":"bytes32","indexed":true},
  {"name":"seed","type":"uint256","indexed":true},
  {"name":"result","type":"tuple","indexed":false,"components":[
   {"name":"submitterMemberIndex","type":"uint256"},
   {"name":"groupPubKey","type":"bytes"},
   {"name":"misbehavedMembersIndices","type":"uint8[]"},
   {"name":"signatures","type":"bytes"},
   {"name":"signingMembersIndices","type":"uint256[]"},
   {"name":"members","type":"uint32[]"},
   {"name":"membersHash","type":"bytes32"}]}]}
]`

var (
	parsedABI = mustParseABI(contractsABI)

	topicWalletClosed       = crypto.Keccak256Hash([]byte("WalletClosed(bytes32,bytes20)"))
	topicWalletCreated      = crypto.Keccak256Hash([]byte("WalletCreated(bytes32,bytes32)"))
	topicDkgResultSubmitted = crypto.Keccak256Hash([]byte(
		"DkgResultSubmitted(bytes32,uint256,(uint256,bytes,uint8[],bytes,uint256[],uint32[],bytes32))",
	))
)

func mustParseABI(definition string) abi.ABI {
	parsed, err := abi.JSON(strings.NewReader(definition))
	if err != nil {
		panic(err)
	}
	return parsed
}

// Client reads tBTC contracts over Ethereum JSON-RPC.
type Client struct {
	rpc            *ethclient.Client
	Bridge         common.Address
	WalletRegistry common.Address
}

// Dial connects to an Ethereum JSON-RPC endpoint.
func Dial(ctx context.Context, url string) (*Client, error) {
	rpc, err := ethclient.DialContext(ctx, url)
	if err != nil {
		return nil, err
	}
	return &Client{rpc: rpc, Bridge: MainnetBridge, WalletRegistry: MainnetWalletRegistry}, nil
}

// ChainID returns the connected chain's ID.
func (c *Client) ChainID(ctx context.Context) (*big.Int, error) {
	return c.rpc.ChainID(ctx)
}

// BridgeWallet is the Bridge's record of a wallet.
type BridgeWallet struct {
	EcdsaWalletID [32]byte
	MainUtxoHash  [32]byte
	State         WalletState
}

// bridgeWalletRecord matches the Bridge's Wallets.Wallet struct.
type bridgeWalletRecord struct {
	EcdsaWalletID                          [32]byte `json:"ecdsaWalletID"`
	MainUtxoHash                           [32]byte `json:"mainUtxoHash"`
	PendingRedemptionsValue                uint64   `json:"pendingRedemptionsValue"`
	CreatedAt                              uint32   `json:"createdAt"`
	MovingFundsRequestedAt                 uint32   `json:"movingFundsRequestedAt"`
	ClosingStartedAt                       uint32   `json:"closingStartedAt"`
	PendingMovedFundsSweepRequestsCount    uint32   `json:"pendingMovedFundsSweepRequestsCount"`
	State                                  uint8    `json:"state"`
	MovingFundsTargetWalletsCommitmentHash [32]byte `json:"movingFundsTargetWalletsCommitmentHash"`
}

// Wallet returns the Bridge's record of the wallet with the given public key
// hash.
func (c *Client) Wallet(ctx context.Context, pkh [20]byte) (*BridgeWallet, error) {
	data, err := parsedABI.Pack("wallets", pkh)
	if err != nil {
		return nil, err
	}
	out, err := c.call(ctx, c.Bridge, data)
	if err != nil {
		return nil, err
	}
	values, err := parsedABI.Unpack("wallets", out)
	if err != nil {
		return nil, err
	}
	record := abi.ConvertType(values[0], new(bridgeWalletRecord)).(*bridgeWalletRecord)
	return &BridgeWallet{
		EcdsaWalletID: record.EcdsaWalletID,
		MainUtxoHash:  record.MainUtxoHash,
		State:         WalletState(record.State),
	}, nil
}

// ClosedWallet is a WalletClosed event.
type ClosedWallet struct {
	WalletID      [32]byte
	PublicKeyHash [20]byte
	Block         uint64
}

// ClosedWallets returns every WalletClosed event from fromBlock on, in
// chain order.
func (c *Client) ClosedWallets(ctx context.Context, fromBlock uint64) ([]ClosedWallet, error) {
	logs, err := c.logs(ctx, c.Bridge, topicWalletClosed, fromBlock)
	if err != nil {
		return nil, err
	}
	closed := make([]ClosedWallet, 0, len(logs))
	for _, log := range logs {
		if len(log.Topics) != 3 {
			continue
		}
		var w ClosedWallet
		copy(w.WalletID[:], log.Topics[1][:])
		copy(w.PublicKeyHash[:], log.Topics[2][:20])
		w.Block = log.BlockNumber
		closed = append(closed, w)
	}
	return closed, nil
}

// DkgResult is the part of a DKG result needed to rebuild a wallet's
// signing group.
type DkgResult struct {
	GroupPublicKey           []byte // 64 bytes, X || Y
	MisbehavedMembersIndices []uint8
	Members                  []uint32
}

// SigningGroupIDs returns the sortition pool IDs of the wallet's final
// signing group, in member index order: the DKG members minus the
// misbehaved ones, as keep-core's finalSigningGroup computes it.
func (r *DkgResult) SigningGroupIDs() []uint32 {
	misbehaved := make(map[int]bool)
	for _, index := range r.MisbehavedMembersIndices {
		misbehaved[int(index)] = true
	}
	var ids []uint32
	for i, id := range r.Members {
		if !misbehaved[i+1] {
			ids = append(ids, id)
		}
	}
	return ids
}

// WalletDkgResults returns the DKG result of every wallet created since
// fromBlock, keyed by ECDSA wallet ID.
func (c *Client) WalletDkgResults(ctx context.Context, fromBlock uint64) (map[[32]byte]*DkgResult, error) {
	created, err := c.logs(ctx, c.WalletRegistry, topicWalletCreated, fromBlock)
	if err != nil {
		return nil, err
	}
	submitted, err := c.logs(ctx, c.WalletRegistry, topicDkgResultSubmitted, fromBlock)
	if err != nil {
		return nil, err
	}

	byResultHash := make(map[common.Hash]*DkgResult)
	event := parsedABI.Events["DkgResultSubmitted"]
	for _, log := range submitted {
		if len(log.Topics) != 3 {
			continue
		}
		values, err := event.Inputs.NonIndexed().Unpack(log.Data)
		if err != nil {
			return nil, fmt.Errorf("cannot decode DKG result in tx %s: %w", log.TxHash, err)
		}
		type result struct {
			SubmitterMemberIndex     *big.Int   `json:"submitterMemberIndex"`
			GroupPubKey              []byte     `json:"groupPubKey"`
			MisbehavedMembersIndices []uint8    `json:"misbehavedMembersIndices"`
			Signatures               []byte     `json:"signatures"`
			SigningMembersIndices    []*big.Int `json:"signingMembersIndices"`
			Members                  []uint32   `json:"members"`
			MembersHash              [32]byte   `json:"membersHash"`
		}
		decoded := abi.ConvertType(values[0], new(result)).(*result)
		byResultHash[log.Topics[1]] = &DkgResult{
			GroupPublicKey:           decoded.GroupPubKey,
			MisbehavedMembersIndices: decoded.MisbehavedMembersIndices,
			Members:                  decoded.Members,
		}
	}

	results := make(map[[32]byte]*DkgResult)
	for _, log := range created {
		if len(log.Topics) != 3 {
			continue
		}
		result, ok := byResultHash[log.Topics[2]]
		if !ok {
			return nil, fmt.Errorf("no DKG result %s for wallet %s", log.Topics[2], log.Topics[1])
		}
		var walletID [32]byte
		copy(walletID[:], log.Topics[1][:])
		results[walletID] = result
	}
	return results, nil
}

// OperatorAddresses maps sortition pool IDs to operator addresses.
func (c *Client) OperatorAddresses(ctx context.Context, ids []uint32) (map[uint32]common.Address, error) {
	data, err := parsedABI.Pack("sortitionPool")
	if err != nil {
		return nil, err
	}
	out, err := c.call(ctx, c.WalletRegistry, data)
	if err != nil {
		return nil, err
	}
	values, err := parsedABI.Unpack("sortitionPool", out)
	if err != nil {
		return nil, err
	}
	pool := values[0].(common.Address)

	unique := make(map[uint32]bool)
	var query []uint32
	for _, id := range ids {
		if !unique[id] {
			unique[id] = true
			query = append(query, id)
		}
	}

	data, err = parsedABI.Pack("getIDOperators", query)
	if err != nil {
		return nil, err
	}
	out, err = c.call(ctx, pool, data)
	if err != nil {
		return nil, err
	}
	values, err = parsedABI.Unpack("getIDOperators", out)
	if err != nil {
		return nil, err
	}
	addresses := values[0].([]common.Address)
	if len(addresses) != len(query) {
		return nil, fmt.Errorf("sortition pool returned %d addresses for %d ids", len(addresses), len(query))
	}

	result := make(map[uint32]common.Address, len(query))
	for i, id := range query {
		if addresses[i] == (common.Address{}) {
			return nil, fmt.Errorf("sortition pool has no operator for id %d", id)
		}
		result[id] = addresses[i]
	}
	return result, nil
}

func (c *Client) call(ctx context.Context, to common.Address, data []byte) ([]byte, error) {
	return c.rpc.CallContract(ctx, ethereum.CallMsg{To: &to, Data: data}, nil)
}

// logs fetches logs from fromBlock to the latest block. It first asks for
// the whole range, retries a failed request once, and then halves the range
// until the endpoint accepts it.
func (c *Client) logs(
	ctx context.Context,
	address common.Address,
	topic common.Hash,
	fromBlock uint64,
) ([]types.Log, error) {
	latest, err := c.rpc.BlockNumber(ctx)
	if err != nil {
		return nil, err
	}

	var (
		all     []types.Log
		span    = latest - fromBlock + 1
		start   = fromBlock
		retried = false
	)
	for start <= latest {
		end := start + span - 1
		if end > latest {
			end = latest
		}
		logs, err := c.rpc.FilterLogs(ctx, ethereum.FilterQuery{
			FromBlock: new(big.Int).SetUint64(start),
			ToBlock:   new(big.Int).SetUint64(end),
			Addresses: []common.Address{address},
			Topics:    [][]common.Hash{{topic}},
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			message := strings.ToLower(err.Error())
			for _, fatal := range []string{"403", "401", "forbidden", "unauthorized", "token", "archive"} {
				if strings.Contains(message, fatal) {
					return nil, fmt.Errorf(
						"eth_getLogs refused (%w); use an RPC endpoint that serves historical logs", err,
					)
				}
			}
			if !retried {
				retried = true
				select {
				case <-time.After(2 * time.Second):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				continue
			}
			if span <= 1_000 {
				return nil, fmt.Errorf("eth_getLogs %d-%d: %w", start, end, err)
			}
			span /= 2
			retried = false
			continue
		}
		all = append(all, logs...)
		start = end + 1
		retried = false
	}
	return all, nil
}
