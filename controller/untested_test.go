package controller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nemu-x/desync"
)

// A full fake queue counts neither against the strategy nor the target: the
// next request tries again at once, and the ranking is unchanged.
func TestControllerUntestedIsNotAFailure(t *testing.T) {
	for name, cause := range map[string]error{
		"fake queue":              fmt.Errorf("dial: %w", desync.ErrFakeBusy),
		"fake queue, no time":     fmt.Errorf("%w: %w", desync.ErrFakeBusy, os.ErrDeadlineExceeded),
		"the application's error": fmt.Errorf("remote core: %w", ErrUntested),
	} {
		t.Run(name, func(t *testing.T) {
			var busy atomic.Bool
			busy.Store(true)
			cfg := config()
			c := controller(t, cfg, ProbeFunc(func(context.Context, Target, string) (Proof, error) {
				if busy.Load() {
					return Proof{}, cause
				}
				return Proof{Level: Application}, nil
			}))
			_, err := c.Select(context.Background(), target, SelectOptions{})
			if !errors.Is(err, ErrNoStrategy) || !errors.Is(err, ErrUntested) {
				t.Fatalf("Select: %v", err)
			}
			for _, x := range c.Export().Entries[0].Candidates {
				if x.Failures != 0 || !x.NegativeUntil.IsZero() || x.Untested != 1 || x.LastCode != "untested" {
					t.Errorf("%+v", x)
				}
			}
			busy.Store(false)
			if s := choose(t, c, target, SelectOptions{}); s.Strategy != "a" {
				t.Fatalf("%+v", s)
			}
		})
	}
}

// The time of a probe may run out in the fake queue.
func TestControllerUntestedOutlivesTheProbeTimeout(t *testing.T) {
	cfg := config()
	cfg.ProbeTimeout = 20 * time.Millisecond
	c := controller(t, cfg, ProbeFunc(func(ctx context.Context, _ Target, _ string) (Proof, error) {
		<-ctx.Done()
		return Proof{}, fmt.Errorf("%w: %w", desync.ErrFakeBusy, ctx.Err())
	}))
	if _, err := c.Select(context.Background(), target, SelectOptions{}); !errors.Is(err, ErrUntested) {
		t.Fatal(err)
	}
	for _, x := range c.Export().Entries[0].Candidates {
		if x.Failures != 0 || !x.NegativeUntil.IsZero() {
			t.Errorf("%+v", x)
		}
	}
}

// Real failures keep counting next to an untested strategy.
func TestControllerFailureNextToUntested(t *testing.T) {
	c := controller(t, config(), ProbeFunc(func(_ context.Context, _ Target, id string) (Proof, error) {
		if id == "a" {
			return Proof{}, desync.ErrFakeBusy
		}
		return Proof{}, errors.New("reset")
	}))
	if _, err := c.Select(context.Background(), target, SelectOptions{}); !errors.Is(err, ErrUntested) {
		t.Fatal(err)
	}
	for _, x := range c.Export().Entries[0].Candidates {
		if failed := x.Strategy != "a"; failed != (x.Failures == 1) || failed == x.NegativeUntil.IsZero() {
			t.Errorf("%+v", x)
		}
	}
}

// A background check that finds the queue full does not replace the strategy
// in use with another one.
func TestControllerUntestedRevalidationKeepsTheStrategy(t *testing.T) {
	var busy atomic.Bool
	var other atomic.Int32
	var now atomic.Int64
	base := time.Now()
	cfg := config()
	cfg.Now = func() time.Time { return base.Add(time.Duration(now.Load())) }
	cfg.CacheTTL, cfg.RevalidateAfter = time.Hour, time.Minute
	cfg.BackgroundRevalidate = true
	c := controller(t, cfg, ProbeFunc(func(_ context.Context, _ Target, id string) (Proof, error) {
		if id == "a" {
			if busy.Load() {
				return Proof{}, desync.ErrFakeBusy
			}
			return Proof{Level: Application}, nil
		}
		if busy.Load() {
			other.Add(1)
			return Proof{Level: Application}, nil
		}
		return Proof{}, errors.New("reset")
	}))
	if s := choose(t, c, target, SelectOptions{}); s.Strategy != "a" {
		t.Fatalf("%+v", s)
	}
	busy.Store(true)
	now.Store(int64(2 * time.Minute))
	choose(t, c, target, SelectOptions{}) // starts the background check
	waitFor(t, func() bool {
		s := c.Status()
		return s.Discoveries == 0 && s.Attempts[len(s.Attempts)-1].Outcome == "untested"
	})
	if s := choose(t, c, target, SelectOptions{}); s.Strategy != "a" || other.Load() != 0 {
		t.Fatalf("%+v, %d others probed", s, other.Load())
	}
}
