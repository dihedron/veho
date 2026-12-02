package main

import (
	"strings"
	"testing"

	"github.com/dihedron/veho/internal/config"
)

// DM-T1, SM-T1: the database's mark against the mode, and one node.
func TestModeRefusal(t *testing.T) {
	for _, c := range []struct {
		mode   config.Mode
		marked bool
		others int
		want   string
	}{
		{config.ModeFull, false, 5, ""},
		{config.ModeSingle, false, 0, ""},
		{config.ModeDevelopment, true, 0, ""},
		{config.ModeFull, true, 0, "development one"},
		{config.ModeSingle, true, 0, "development one"},
		{config.ModeDevelopment, false, 0, "needs a development database"},
		{config.ModeSingle, false, 1, "runs one node"},
		{config.ModeDevelopment, true, 2, "runs one node"},
	} {
		err := modeRefusal(c.mode, c.marked, c.others)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s, marked %v, %d others: %v, want %q", c.mode, c.marked, c.others, err, c.want)
		}
	}
}
