package worker

import (
	"context"

	runtime "example.com/platform/out/controller"
)

func Run(ctx context.Context, metrics *runtime.Metrics) error { <-ctx.Done(); return nil }
