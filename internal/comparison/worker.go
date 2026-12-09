package comparison

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"sync"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/storage/sqlite"
)

// WorkerCount is 1 to 4. Zero means one worker per CPU, capped at 4.
func WorkerCount(configured int) int {
	if configured > 0 {
		if configured > 4 {
			return 4
		}
		return configured
	}
	n := runtime.NumCPU()
	if n < 1 {
		return 1
	}
	if n > 4 {
		return 4
	}
	return n
}

// Pool claims pending comparisons. A crash leaves the row running; startup
// recovery puts it back to pending without resetting the attempt counter.
type Pool struct {
	DB      *sqlite.Store
	Svc     *Service
	Log     *slog.Logger
	Backoff []time.Duration
	N       int

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// Start launches the workers. Stop waits for them to leave their current claim.
func (p *Pool) Start() {
	if p.N <= 0 {
		p.N = 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	for i := 0; i < p.N; i++ {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.loop(ctx)
		}()
	}
}

// Stop asks workers to exit and waits.
func (p *Pool) Stop() {
	if p.cancel != nil {
		p.cancel()
	}
	p.wg.Wait()
}

func (p *Pool) loop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		cmp, ok, err := p.DB.Claim(ctx, time.Now())
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			p.Log.Error("réclamation de comparaison", slog.String("err", err.Error()))
			if !sleep(ctx, time.Second) {
				return
			}
			continue
		}
		if !ok {
			if !sleep(ctx, 400*time.Millisecond) {
				return
			}
			continue
		}
		p.run(ctx, cmp)
	}
}

func (p *Pool) run(ctx context.Context, cmp model.Comparison) {
	err := p.Svc.Execute(ctx, cmp)
	if ctx.Err() != nil {
		// Leave the row running. Recovery will requeue it and keep the counter.
		return
	}
	if err == nil {
		p.Log.Info("comparaison terminée", slog.String("id", cmp.ID), slog.String("status", string(cmp.Status)))
		return
	}
	classified := Classify(err)
	var tmp *TemporaryError
	temporary := errors.As(classified, &tmp)
	code := "comparison_error"
	if temporary {
		code = "temporary"
	}
	if rerr := p.DB.RetryOrFail(context.Background(), cmp.ID, cmp.AttemptCount, cmp.MaxAttempts, temporary, code, err.Error(), p.Backoff, time.Now()); rerr != nil {
		p.Log.Error("échec d'enregistrement de comparaison", slog.String("id", cmp.ID), slog.String("err", rerr.Error()))
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
