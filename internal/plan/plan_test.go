package plan

import (
	"reflect"
	"testing"
)

func TestSelectSigners(t *testing.T) {
	// Seats: A has 3 (1,4,6), B has 2 (2,5), C has 1 (3), D (7) is not committed.
	group := []string{"0xA", "0xB", "0xC", "0xA", "0xB", "0xA", "0xD"}
	participants := map[string]bool{"0xa": true, "0xb": true, "0xc": true}

	cases := []struct {
		target int
		want   []int
	}{
		{0, []int{1, 2, 3, 4, 5, 6}}, // everyone committed
		{3, []int{1, 4, 6}},          // A alone reaches 3
		{4, []int{1, 2, 4, 5, 6}},    // A then B
		{6, []int{1, 2, 3, 4, 5, 6}}, // all three needed
		{9, []int{1, 2, 3, 4, 5, 6}}, // not reachable: all committed seats
	}
	for _, c := range cases {
		if got := selectSigners(group, participants, c.target); !reflect.DeepEqual(got, c.want) {
			t.Errorf("target %d: got %v, want %v", c.target, got, c.want)
		}
	}
}
