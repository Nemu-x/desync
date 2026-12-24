package desync

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFakeHoldOptions(t *testing.T) {
	for _, tc := range []struct {
		hold, timeout time.Duration
		ok            bool
	}{
		{0, 0, true},
		{0, time.Millisecond, true}, // the default is cut short, not rejected
		{time.Millisecond, 0, true},
		{100 * time.Millisecond, time.Second, true},
		{-1, 0, false},
		{time.Second, time.Second, false},
		{3 * time.Second, 0, false},
	} {
		err := Options{Fake: &FakeOptions{TTL: 4, Hold: tc.hold, Timeout: tc.timeout}}.Validate()
		if errors.Is(err, ErrFakeUnsupported) {
			err = nil // the options are valid, the platform lacks the fake
		}
		if (err == nil) != tc.ok {
			t.Errorf("hold %v timeout %v: %v", tc.hold, tc.timeout, err)
		}
	}
	base := Options{Fake: &FakeOptions{TTL: 4}}.Key()
	if strings.Contains(base, "hold") {
		t.Errorf("the default hold changed the key: %s", base)
	}
	if key := (Options{Fake: &FakeOptions{TTL: 4, Hold: time.Millisecond}}).Key(); key != strings.Replace(base, ",payload:default", ",payload:default,hold:1000000", 1) {
		t.Errorf("key %s", key)
	}
}
