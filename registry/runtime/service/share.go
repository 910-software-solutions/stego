package service

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strconv"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// TenantConnectionsSetting is the most connections of the main pool that the requests of one tenant hold at one time
// while another tenant is active, from 1 to the size of the pool, where the size of the pool shares nothing. A tenant with
// no other one beside it may hold each of them. With no value it is the size less one
// quarter of it, rounded up, and at least 1 (ST-SUP-RP10-LC68).
const TenantConnectionsSetting = "STEGO_DATABASE_TENANT_CONNECTIONS"

// ShareBusyEvent is the event of the warn line of a call that got no connection because the calls of its tenant hold
// the share of the tenant.
const ShareBusyEvent = "database.share.busy"

// tenantConnections reads TenantConnectionsSetting, or gives 0 with no value. New compares it with the size of the pool.
func tenantConnections() (int, error) {
	value, present := os.LookupEnv(TenantConnectionsSetting)
	if !present {
		return 0, nil
	}
	number, err := strconv.Atoi(value)
	if err != nil || number < 1 || strconv.Itoa(number) != value {
		return 0, settingError(TenantConnectionsSetting, "must be a whole number of 1 or more")
	}
	return number, nil
}

// sharedPool gives the share of a pool of size connections of which one tenant beside others holds at most per, or the
// default for 0 (ST-SUP-RP10-LC68); nil shares nothing. It refuses a per that is over size, because that number does not do what it
// says.
func sharedPool(size, per int) (limit.Places, error) {
	if per > size {
		return nil, settingError(TenantConnectionsSetting, "must be at most the size of the pool, which STEGO_DATABASE_MAX_OPEN_CONNECTIONS gives")
	}
	if per == 0 {
		per = max(size-(size+3)/4, 1)
	}
	share := limit.NewShare(size, per).Lend(0)
	if share == nil {
		return nil, nil
	}
	return &loggedPlaces{places: share, log: authz.NewCauseLog(nil)}, nil
}

// loggedPlaces are places that log the calls that they refuse, at most one line in each authz.LogEvery, so that an
// operator can tell a busy tenant from a database that is down. The line names no tenant.
type loggedPlaces struct {
	places limit.Places
	log    *authz.CauseLog
}

func (s *loggedPlaces) Take(ctx context.Context, tenant string) (func(), error) {
	give, err := s.places.Take(ctx, tenant)
	if errors.Is(err, limit.ErrBusy) {
		if ok, held := s.log.Allow(ShareBusyEvent); ok {
			slog.WarnContext(ctx, "service: the calls of one tenant hold its share of the database connections, so another call of it was answered 503",
				otel.SlogEventKey, ShareBusyEvent, "held_back", held)
		}
	}
	return give, err
}
