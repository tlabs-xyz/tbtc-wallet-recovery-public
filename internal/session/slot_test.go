package session_test

import (
	"testing"
	"time"

	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/manifest"
	"github.com/tlabs-xyz/tbtc-wallet-recovery/internal/session"
)

func TestNextSlot(t *testing.T) {
	start := time.Unix(1_000_000, 0)
	s := manifest.Session{StartTime: start.Unix(), AnnounceSeconds: 60, SigningSeconds: 240}

	cases := []struct {
		now       time.Time
		wantSlot  int64
		wantStart time.Time
	}{
		{start.Add(-time.Hour), 0, start},                               // before the session
		{start, 0, start},                                               // at the start
		{start.Add(2 * time.Second), 0, start},                          // within the join grace
		{start.Add(10 * time.Second), 1, start.Add(300 * time.Second)},  // too late for slot 0
		{start.Add(301 * time.Second), 1, start.Add(300 * time.Second)}, // just after slot 1 began
		{start.Add(899 * time.Second), 3, start.Add(900 * time.Second)}, // waits for slot 3
	}
	for _, c := range cases {
		slot, slotStart := session.NextSlot(s, c.now)
		if slot != c.wantSlot || !slotStart.Equal(c.wantStart) {
			t.Errorf("now=%v: got slot %d at %v, want %d at %v", c.now.Sub(start), slot, slotStart.Sub(start), c.wantSlot, c.wantStart.Sub(start))
		}
	}
}
