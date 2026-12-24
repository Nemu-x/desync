package desync

import (
	"errors"
	"math"
	"testing"
)

func TestFakePrefixOutsideHello(t *testing.T) {
	if !SupportsFake() {
		t.Skip("no fake on this platform")
	}
	hello := defaultFakeTLS()
	n := len(hello)
	max := (*ClientHelloOptions)(nil).limits().wireSize()
	for _, tc := range []struct {
		prefix         int
		valid, fitting bool
	}{
		{n - 1, true, true}, {n, true, false}, {600, true, false}, {max, true, false}, {max + 1, false, false}, {math.MaxInt, false, false},
		{-(n - 1), true, true}, {-n, true, false}, {-max, true, false}, {-max - 1, false, false}, {math.MinInt, false, false},
	} {
		o := Options{Fake: &FakeOptions{TTL: 5, Prefix: tc.prefix}}
		if err := o.Validate(); (err == nil) != tc.valid || err != nil && !errors.Is(err, ErrFakePrefix) {
			t.Errorf("prefix %d: Validate %v", tc.prefix, err)
		}
		if tc.fitting {
			continue
		}
		w := &writeCounter{}
		if _, err := WrapConn(w, o).Write(hello); !errors.Is(err, ErrFakePrefix) || w.writes != 0 {
			t.Errorf("prefix %d: write %v, %d writes", tc.prefix, err, w.writes)
		}
	}
	// Record cuts lengthen the hello, so they raise the bound.
	o := Options{TLSRec: []Pos{{Offset: 9}}, Fake: &FakeOptions{TTL: 5, Prefix: max + recordHeaderLen}}
	if err := o.Validate(); err != nil {
		t.Error(err)
	}
}
