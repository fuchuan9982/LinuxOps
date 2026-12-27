// Package batch 提供有并发上限的批量执行，结果按输入顺序返回。
package batch

import (
	"context"
	"sync"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/hosts"
)

// Result 是一台服务器的执行结果。
type Result struct {
	Host     hosts.Host
	Output   string
	Err      error
	Duration time.Duration
}

// OK 表示该台执行成功。
func (r Result) OK() bool { return r.Err == nil }

// HostRunner 对单台服务器执行任务，由调用方注入（便于测试与复用）。
type HostRunner func(ctx context.Context, host hosts.Host) (string, error)

// RunHosts 以最多 concurrency 台并发执行 runner；concurrency <=0 时取 10，上限 100。
// onDone（可为 nil）在每台完成时被调用，调用顺序为完成顺序，
// 从工作 goroutine 调用，GUI 侧需自行切回 UI 线程。
func RunHosts(ctx context.Context, list []hosts.Host, concurrency int, runner HostRunner, onDone func(Result)) []Result {
	if concurrency <= 0 {
		concurrency = 10
	}
	if concurrency > 100 {
		concurrency = 100
	}
	results := make([]Result, len(list))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, host := range list {
		wg.Add(1)
		go func(i int, host hosts.Host) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[i] = Result{Host: host, Err: ctx.Err()}
				if onDone != nil {
					onDone(results[i])
				}
				return
			}
			defer func() { <-sem }()
			start := time.Now()
			out, err := runner(ctx, host)
			results[i] = Result{Host: host, Output: out, Err: err, Duration: time.Since(start)}
			if onDone != nil {
				onDone(results[i])
			}
		}(i, host)
	}
	wg.Wait()
	return results
}

// Summary 统计成功/失败数量。
func Summary(results []Result) (ok, failed int) {
	for _, r := range results {
		if r.OK() {
			ok++
		} else {
			failed++
		}
	}
	return ok, failed
}
