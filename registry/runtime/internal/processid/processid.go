// Package processid holds the instance identity of the process, so that the lines before the telemetry runtime starts,
// such as those of a start that waits for its database, name the instance that each later line and signal names
// (ST-SUP-RP03-LC16).
package processid

import "sync/atomic"

var identity atomic.Pointer[string]

// Set gives the identity of the process. The first value stays.
func Set(id string) { identity.CompareAndSwap(nil, &id) }

// Get is the identity of the process, or empty when no part set one.
func Get() string {
	if id := identity.Load(); id != nil {
		return *id
	}
	return ""
}
