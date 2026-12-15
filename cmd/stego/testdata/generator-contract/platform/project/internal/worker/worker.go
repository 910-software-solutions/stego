package worker

import (
	"context"

	runtime "github.com/910-software-solutions/stego/registry/runtime/controller"
)

func Run(ctx context.Context, metrics *runtime.Metrics) error { <-ctx.Done(); return nil }
