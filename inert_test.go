package desync

import (
	"bytes"
	"math"
	"reflect"
	"testing"
)

func TestInertPositions(t *testing.T) {
	sni := func(n int) Pos { return Pos{Offset: n, FromSNI: true} }
	abs := func(n int) Pos { return Pos{Offset: n} }
	wire := (*ClientHelloOptions)(nil).limits().wireSize()
	size := DefaultMaxClientHelloSize
	o := Options{
		TLSRec: []Pos{abs(-1), abs(0), abs(5), abs(6), abs(wire - 1), abs(wire), sni(-3), sni(-size), sni(size - 1), sni(size)},
		Split:  []Pos{abs(-1), abs(0), abs(1), sni(1), sni(math.MaxInt), sni(math.MinInt)},
		Random: &RandomOptions{
			TLSRec: []RandomCut{{From: abs(-9), To: abs(5)}, {From: abs(0), To: abs(6)}, {From: sni(0), To: sni(math.MaxInt)}},
			Split:  []RandomCut{{From: abs(0), To: abs(5)}, {From: abs(wire), To: abs(wire + 1)}, {From: sni(size), To: sni(size)}, {From: abs(1), To: abs(40)}},
		},
	}
	want := []string{
		"tlsrec -1", "tlsrec 0", "tlsrec 5", "tlsrec " + abs(wire).String(), "tlsrec " + sni(-size).String(), "tlsrec " + sni(size).String(),
		"split -1", "split 0", "split " + sni(math.MaxInt).String(), "split " + sni(math.MinInt).String(),
		"random tlsrec -9..5",
		"random split 0..5", "random split " + abs(wire).String() + ".." + abs(wire+1).String(), "random split " + sni(size).String() + ".." + sni(size).String(),
	}
	if got := o.InertPositions(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got := (Options{}).InertPositions(); got != nil {
		t.Fatal(got)
	}
	// They stay accepted: a configuration that loads today keeps loading.
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
}

// What InertPositions names really leaves the hello in one unchanged write,
// and what it does not name can cut one.
func TestInertPositionsMatchTheWrites(t *testing.T) {
	hello := defaultFakeTLS()
	for at := -3; at <= 8; at++ {
		p := []Pos{{Offset: at}}
		r := []RandomCut{{From: p[0], To: p[0]}}
		for name, o := range map[string]Options{
			"tlsrec":        {TLSRec: p},
			"split":         {Split: p},
			"random tlsrec": {Random: &RandomOptions{TLSRec: r}},
			"random split":  {Random: &RandomOptions{Split: r}},
		} {
			w := &writeCounter{}
			if _, err := WrapConn(w, o).Write(hello); err != nil {
				t.Fatal(name, at, err)
			}
			unchanged := w.writes == 1 && bytes.Equal(w.data.Bytes(), hello)
			if inert := len(o.InertPositions()) > 0; inert != unchanged {
				t.Errorf("%s %d: inert %v, hello unchanged %v", name, at, inert, unchanged)
			}
		}
	}
}
