package controller

import (
	"context"
	"errors"
	"testing"
	"time"
)

// blockSlots occupies n probe slots until the returned function is called.
func blockSlots(t *testing.T, c *Controller, n int) (release func()) {
	t.Helper()
	for i := 0; i < n; i++ {
		c.sem <- struct{}{}
	}
	return func() {
		for i := 0; i < n; i++ {
			<-c.sem
		}
	}
}

// ProbeTimeout does not run while a probe waits for a slot that other targets
// hold: a working strategy is verified once the slot is free.
func TestControllerQueueTimeIsNotAFailure(t *testing.T) {
	cfg := config()
	cfg.MaxConcurrentProbes = 1
	cfg.ProbeTimeout = 200 * time.Millisecond
	cfg.DiscoveryTimeout = 30 * time.Second
	c := controller(t, cfg, ProbeFunc(func(ctx context.Context, _ Target, _ string) (Proof, error) {
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > cfg.ProbeTimeout {
			t.Errorf("probe deadline %v, %v", d, ok)
		}
		return Proof{Level: Application}, ctx.Err()
	}))
	release := blockSlots(t, c, 1)
	timer := time.AfterFunc(3*cfg.ProbeTimeout, release)
	defer timer.Stop()
	s := choose(t, c, target, SelectOptions{})
	if s.Strategy != "a" || s.ProbeAttempts != 1 || s.QueueDuration < cfg.ProbeTimeout {
		t.Fatalf("%+v", s)
	}
	for _, x := range c.Export().Entries[0].Candidates {
		if x.Failures != 0 || !x.NegativeUntil.IsZero() {
			t.Fatalf("queue time counted as a failure: %+v", x)
		}
	}
}

// A discovery that spends its whole budget in the queue is neither a strategy
// failure nor a negative result of the target.
func TestControllerQueuedDiscoveryIsNotCached(t *testing.T) {
	cfg := config()
	cfg.MaxConcurrentProbes = 1
	cfg.DiscoveryTimeout = 100 * time.Millisecond
	c := controller(t, cfg, ProbeFunc(func(context.Context, Target, string) (Proof, error) {
		return Proof{Level: Application}, nil
	}))
	release := blockSlots(t, c, 1)
	_, err := c.Select(context.Background(), target, SelectOptions{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(c.Status().Attempts) == 1 })
	if a := c.Status().Attempts[0]; a.Outcome != "canceled" {
		t.Fatalf("%+v", a)
	}
	release()
	if s := choose(t, c, target, SelectOptions{}); s.Strategy != "a" {
		t.Fatalf("%+v", s)
	}
}

// A caller never joins a discovery that its last waiter canceled. The planted
// discovery never finishes, which holds open the window between the
// cancellation and the end of the discovery's goroutine.
func TestControllerDoesNotJoinCanceledDiscovery(t *testing.T) {
	c := controller(t, config(), ProbeFunc(func(context.Context, Target, string) (Proof, error) {
		return Proof{Level: Application}, nil
	}))
	key, err := normalize(target)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	e, err := c.entryLocked(key)
	if err != nil {
		t.Fatal(err)
	}
	fctx, fcancel := context.WithCancel(context.Background())
	planted := &flight{ctx: fctx, cancel: fcancel, done: make(chan struct{}), entry: e}
	c.flights[key] = planted
	c.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan error, 1)
	go func() { _, err := c.Select(ctx, target, SelectOptions{}); out <- err }()
	waitFor(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return planted.waiters == 1 })
	cancel()
	if err := await(t, out); !errors.Is(err, context.Canceled) || fctx.Err() == nil {
		t.Fatal(err, fctx.Err())
	}
	live, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if s, err := c.Select(live, target, SelectOptions{}); err != nil || s.Strategy != "a" {
		t.Fatalf("%+v, %v", s, err)
	}
}
