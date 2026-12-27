package ops

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

type BatchResult struct {
	Server     model.Server
	Status     string
	Output     string
	Error      string
	StartedAt  time.Time
	FinishedAt time.Time
}

// RunBatch applies one operation to explicitly selected hosts with bounded concurrency.
// Results preserve input order; each host receives its own timeout.
func RunBatch(ctx context.Context, servers []model.Server, concurrency int, hostTimeout time.Duration, run func(context.Context, model.Server) (string, error)) []BatchResult {
	results := make([]BatchResult, len(servers))
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > 64 {
		concurrency = 64
	}
	if hostTimeout <= 0 {
		hostTimeout = 30 * time.Second
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				s := servers[i]
				res := BatchResult{Server: s, Status: "running", StartedAt: time.Now()}
				if !s.Enabled {
					res.Status, res.Error = "skipped", "服务器已停用"
				} else if err := ctx.Err(); err != nil {
					res.Status, res.Error = "cancelled", err.Error()
				} else {
					hostCtx, cancel := context.WithTimeout(ctx, hostTimeout)
					output, runErr := run(hostCtx, s)
					res.Output = output
					hostErr := hostCtx.Err()
					cancel()
					if runErr != nil {
						res.Error = runErr.Error()
						if ctx.Err() != nil {
							res.Status = "cancelled"
						} else if errors.Is(hostErr, context.DeadlineExceeded) {
							res.Status = "timeout"
						} else {
							res.Status = "failed"
						}
					} else {
						res.Status = "success"
					}
				}
				res.FinishedAt = time.Now()
				results[i] = res
			}
		}()
	}
feed:
	for i := range servers {
		select {
		case jobs <- i:
		case <-ctx.Done():
			for j := i; j < len(servers); j++ {
				status, message := "cancelled", ctx.Err().Error()
				if !servers[j].Enabled {
					status, message = "skipped", "服务器已停用"
				}
				now := time.Now()
				results[j] = BatchResult{Server: servers[j], Status: status, Error: message, StartedAt: now, FinishedAt: now}
			}
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	return results
}

func ValidateBatchPackage(pkg string) error {
	if !valid(pkg) {
		return fmt.Errorf("无效软件包名")
	}
	return nil
}
