// Package esplora is a minimal client for the Esplora HTTP API (used by
// mempool.space, blockstream.info and self-hosted electrs). It only reads.
package esplora

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// MainnetURL is the default public Esplora endpoint for mainnet. Operators
// should prefer their own instance.
const MainnetURL = "https://mempool.space/api"

// requestInterval spaces out requests so public instances do not throttle.
const requestInterval = 300 * time.Millisecond

// Client queries an Esplora instance.
type Client struct {
	baseURL string
	http    *http.Client

	mutex       sync.Mutex
	lastRequest time.Time
}

// New returns a client for the given base URL.
func New(baseURL string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *Client) pace(ctx context.Context) error {
	c.mutex.Lock()
	wait := time.Until(c.lastRequest.Add(requestInterval))
	if wait < 0 {
		wait = 0
	}
	c.lastRequest = time.Now().Add(wait)
	c.mutex.Unlock()

	select {
	case <-time.After(wait):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// UTXO is an unspent output of an address.
type UTXO struct {
	TxID      string `json:"txid"`
	Vout      uint32 `json:"vout"`
	Value     int64  `json:"value"`
	Confirmed bool
}

// AddressUTXOs returns the unspent outputs of an address.
func (c *Client) AddressUTXOs(ctx context.Context, address string) ([]UTXO, error) {
	var raw []struct {
		TxID   string `json:"txid"`
		Vout   uint32 `json:"vout"`
		Value  int64  `json:"value"`
		Status struct {
			Confirmed bool `json:"confirmed"`
		} `json:"status"`
	}
	if err := c.get(ctx, "/address/"+address+"/utxo", &raw); err != nil {
		return nil, err
	}
	utxos := make([]UTXO, len(raw))
	for i, u := range raw {
		utxos[i] = UTXO{TxID: u.TxID, Vout: u.Vout, Value: u.Value, Confirmed: u.Status.Confirmed}
	}
	return utxos, nil
}

// Output is a transaction output.
type Output struct {
	ScriptPubKey string
	Value        int64
	Confirmed    bool
}

// TxOutput returns one output of a transaction.
func (c *Client) TxOutput(ctx context.Context, txid string, vout uint32) (*Output, error) {
	var tx struct {
		Vout []struct {
			ScriptPubKey string `json:"scriptpubkey"`
			Value        int64  `json:"value"`
		} `json:"vout"`
		Status struct {
			Confirmed bool `json:"confirmed"`
		} `json:"status"`
	}
	if err := c.get(ctx, "/tx/"+txid, &tx); err != nil {
		return nil, err
	}
	if int(vout) >= len(tx.Vout) {
		return nil, fmt.Errorf("transaction %s has no output %d", txid, vout)
	}
	return &Output{
		ScriptPubKey: tx.Vout[vout].ScriptPubKey,
		Value:        tx.Vout[vout].Value,
		Confirmed:    tx.Status.Confirmed,
	}, nil
}

// IsSpent reports whether an output has been spent (in a block or mempool).
func (c *Client) IsSpent(ctx context.Context, txid string, vout uint32) (bool, error) {
	var outspend struct {
		Spent bool `json:"spent"`
	}
	if err := c.get(ctx, fmt.Sprintf("/tx/%s/outspend/%d", txid, vout), &outspend); err != nil {
		return false, err
	}
	return outspend.Spent, nil
}

func (c *Client) get(ctx context.Context, path string, out interface{}) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}

	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(time.Duration(attempt) * 3 * time.Second):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err := c.pace(ctx); err != nil {
			return err
		}
		response, err := c.http.Do(request)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
		response.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500 {
			lastErr = fmt.Errorf("%s: HTTP %d", path, response.StatusCode)
			continue
		}
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("%s: HTTP %d: %s", path, response.StatusCode, strings.TrimSpace(string(body)))
		}
		return json.Unmarshal(body, out)
	}
	return lastErr
}
