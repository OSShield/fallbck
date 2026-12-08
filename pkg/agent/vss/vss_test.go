package vss

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRetryWhileBusy(t *testing.T) {
	errBusy, errOther := errors.New("busy"), errors.New("other")
	busy := func(err error) bool { return err == errBusy }
	run := func(wait time.Duration, results ...error) (int, error) {
		calls := 0
		_, err := retryWhileBusy(context.Background(), wait, time.Millisecond, busy, func() (string, error) {
			err := results[min(calls, len(results)-1)]
			calls++
			return "", err
		})
		return calls, err
	}
	if calls, err := run(time.Second, errBusy, errBusy, nil); err != nil || calls != 3 {
		t.Fatalf("busy then free: %d calls, %v", calls, err)
	}
	if calls, err := run(time.Second, errOther); err != errOther || calls != 1 {
		t.Fatalf("other errors are not retried: %d calls, %v", calls, err)
	}
	if _, err := run(20*time.Millisecond, errBusy); err != errBusy {
		t.Fatalf("still busy after the wait: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := retryWhileBusy(ctx, time.Minute, time.Second, busy, func() (string, error) { return "", errBusy }); err != context.Canceled {
		t.Fatalf("cancelled wait: %v", err)
	}
}
