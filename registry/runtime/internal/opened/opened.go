// Package opened holds the set of the pools that the connector of pgconn opened, so the tenant package can tell such
// a pool from any other (ST-SUP-RP04-LC08) with no import of pgconn, which imports it. It holds weak pointers only,
// so it keeps no pool alive, and a pool made later at a reused address does not match.
package opened

import (
	"database/sql"
	"runtime"
	"sync"
	"weak"
)

var set = struct {
	mu    sync.Mutex
	pools map[weak.Pointer[sql.DB]]struct{}
}{pools: map[weak.Pointer[sql.DB]]struct{}{}}

// Remember puts db in the set. A pool that is no longer reachable leaves the set.
func Remember(db *sql.DB) {
	key := weak.Make(db)
	set.mu.Lock()
	set.pools[key] = struct{}{}
	set.mu.Unlock()
	runtime.AddCleanup(db, func(key weak.Pointer[sql.DB]) {
		set.mu.Lock()
		delete(set.pools, key)
		set.mu.Unlock()
	}, key)
}

// Has tells whether Remember put db in the set. It does not tell whether db is closed.
func Has(db *sql.DB) bool {
	if db == nil {
		return false
	}
	set.mu.Lock()
	_, ok := set.pools[weak.Make(db)]
	set.mu.Unlock()
	return ok
}
