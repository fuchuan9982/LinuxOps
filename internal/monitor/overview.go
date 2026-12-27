package monitor

import (
	"context"
	"errors"
	"sync"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

var errServerDisabled = errors.New("server disabled")

// HostResult is one server's monitoring outcome. A failed or disabled host
// remains in the result set so an overview never silently hides offline hosts.
type HostResult struct {
	Server model.Server
	Metric model.Metric
	Err    error
}

// Collect samples a fixed server set with bounded concurrency. Results retain
// input order, and cancellation prevents workers from starting further samples.
// The sampler should honor ctx and apply its own per-host timeout.
func Collect(ctx context.Context, servers []model.Server, concurrency int, sample func(context.Context, model.Server) (model.Metric, error)) []HostResult {
	results := make([]HostResult, len(servers))
	if len(servers) == 0 {
		return results
	}
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > 64 {
		concurrency = 64
	}
	if sample == nil {
		for i, s := range servers {
			results[i] = HostResult{Server: s, Err: context.Canceled}
		}
		return results
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := concurrency
	if workers > len(servers) {
		workers = len(servers)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				s := servers[i]
				results[i].Server = s
				if !s.Enabled {
					results[i].Err = errServerDisabled
					continue
				}
				if err := ctx.Err(); err != nil {
					results[i].Err = err
					continue
				}
				results[i].Metric, results[i].Err = sample(ctx, s)
			}
		}()
	}
feed:
	for i := range servers {
		select {
		case <-ctx.Done():
			for j := i; j < len(servers); j++ {
				results[j] = HostResult{Server: servers[j], Err: ctx.Err()}
			}
			break feed
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()
	return results
}
