package inspection

import (
	"context"
	"errors"
	"sync"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

// HostResult preserves the input server and its inspection outcome.
type HostResult struct {
	Server model.Server
	Report model.Inspection
	Err    error
}

// Collect inspects hosts with bounded concurrency and preserves input order.
func Collect(ctx context.Context, servers []model.Server, concurrency int, sample func(context.Context, model.Server) (model.Inspection, error)) []HostResult {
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
	jobs := make(chan int)
	var wg sync.WaitGroup
	for worker := 0; worker < concurrency; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				server := servers[i]
				results[i].Server = server
				if err := ctx.Err(); err != nil {
					results[i].Err = err
					continue
				}
				if !server.Enabled {
					results[i].Err = errors.New("服务器已停用")
					continue
				}
				results[i].Report, results[i].Err = sample(ctx, server)
			}
		}()
	}
feed:
	for i := range servers {
		select {
		case jobs <- i:
		case <-ctx.Done():
			for j := i; j < len(servers); j++ {
				results[j] = HostResult{Server: servers[j], Err: ctx.Err()}
			}
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	return results
}
