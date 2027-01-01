package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
)

// TrashPurgeInterval is the interval of the job that deletes the rows whose time in the trash has ended
// (command.TrashPurgeWorker) in the controller mode. Each run tries each such row, so a row that another one refers to is
// tried again more often than once an hour (ST-SUP-RP10-LC76).
const TrashPurgeInterval = 15 * time.Minute

// trashJob is the job that deletes the rows whose time in the trash has ended, for each tenant of the tenant list, or nil
// for a service whose entities keep them. While a row is more than command.PurgeLate past its end, the job is degraded
// and names the entity.
func (svc *Service) trashJob() (*lease.Job, error) {
	if len(svc.parts.Trash) == 0 {
		return nil, nil
	}
	schema, rt := svc.parts.Workers.TenantSchema, svc.treeRuntime()
	if schema == "" || rt == nil {
		return nil, errors.New("service: the purge of the trash needs the schema of the tenant list and a command runtime")
	}
	late := &atomic.Value{}
	late.Store("")
	return &lease.Job{Name: command.TrashPurgeWorker, Interval: TrashPurgeInterval,
		Degraded: func() string { return late.Load().(string) },
		Run: func(ctx context.Context, _ *lease.Held) error {
			report, err := command.PurgeTrash(ctx, rt, schema, svc.parts.Workers.Trees, svc.parts.Trash...)
			if ctx.Err() != nil {
				return err
			}
			reason := ""
			if len(report.Late) > 0 {
				reason = fmt.Sprintf("a row of %s is in the trash more than %.0f hours after its end; another row may still refer to it",
					strings.Join(report.Late, ", "), command.PurgeLate.Hours())
			}
			late.Store(reason)
			return err
		}}, nil
}
