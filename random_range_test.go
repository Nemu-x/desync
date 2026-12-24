package desync

import (
	"bytes"
	"math"
	"net"
	"testing"
)

// writeCounter records what a wrapper writes.
type writeCounter struct {
	net.Conn
	writes int
	data   bytes.Buffer
}

func (w *writeCounter) Write(p []byte) (int, error) { w.writes++; return w.data.Write(p) }
func (w *writeCounter) Close() error                { return nil }

// A range to a huge offset means "to the end of the hello"; the sum with the
// name's offset must not overflow into "nothing".
func TestRandomCutHugeRange(t *testing.T) {
	hello := defaultFakeTLS()
	for _, c := range []RandomCut{
		{From: Pos{0, true}, To: Pos{math.MaxInt, true}},
		{From: Pos{math.MinInt, true}, To: Pos{math.MaxInt, true}},
		{From: Pos{math.MinInt, true}, To: Pos{0, true}},
		{From: Pos{math.MinInt, false}, To: Pos{math.MaxInt, false}},
	} {
		w := &writeCounter{}
		if _, err := WrapConn(w, Options{Random: &RandomOptions{Split: []RandomCut{c}}}).Write(hello); err != nil {
			t.Fatal(err)
		}
		if w.writes != 2 || !bytes.Equal(w.data.Bytes(), hello) {
			t.Errorf("%s..%s: %d writes", c.From, c.To, w.writes)
		}
	}
}
