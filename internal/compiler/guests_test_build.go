//go:build stegotestmodules

package compiler

// The stego of the tests serves guests, so the check of a generated service runs before a release lets one in.
func init() { serveGuests = true }
