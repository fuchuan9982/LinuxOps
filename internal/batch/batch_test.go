package batch

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/hosts"
	"github.com/fuchuan9982/LinuxOps/internal/sshx"
)

func makeHosts(n int) []hosts.Host {
	list := make([]hosts.Host, n)
	for i := range list {
		list[i] = hosts.Host{Name: fmt.Sprintf("h%d", i), Target: sshx.Target{Host: "127.0.0.1", User: "u"}}
	}
	return list
}

func TestRunOrderLimitAndSummary(t *testing.T) {
	var running, peak atomic.Int32
	runner := func(ctx context.Context, h hosts.Host) (string, error) {
		cur := running.Add(1)
		for {
			p := peak.Load()
			if cur <= p || peak.CompareAndSwap(p, cur) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		running.Add(-1)
		if h.Name == "h3" {
			return "", errors.New("boom")
		}
		return "out-" + h.Name, nil
	}
	var done atomic.Int32
	results := RunHosts(context.Background(), makeHosts(10), 3, runner, func(Result) { done.Add(1) })
	if peak.Load() > 3 {
		t.Fatalf("concurrency exceeded: peak %d", peak.Load())
	}
	if done.Load() != 10 {
		t.Fatalf("onDone called %d times", done.Load())
	}
	for i, r := range results {
		if r.Host.Name != fmt.Sprintf("h%d", i) {
			t.Fatalf("order broken at %d: %s", i, r.Host.Name)
		}
	}
	ok, failed := Summary(results)
	if ok != 9 || failed != 1 {
		t.Fatalf("summary ok=%d failed=%d", ok, failed)
	}
}
