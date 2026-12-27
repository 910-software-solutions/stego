package command

import "maps"

// AddFormerStagers gives the runtime the senders of each destination that a release of this environment declared, with
// the permission of each, from the record of the outbox (outbox.Queue.Senders). A consumer decides that permission for
// a message of a sender that its own declaration does not name any more, so a job works off what waits after the
// release that took its senders out. The service calls it before the outbox worker runs.
func (rt *Runtime) AddFormerStagers(senders map[string]map[string]string) {
	rt.formerMu.Lock()
	defer rt.formerMu.Unlock()
	rt.former = make(map[string]map[string]string, len(senders))
	for destination, of := range senders {
		rt.former[destination] = maps.Clone(of)
	}
}

// formerStager gives the permission of a sender that an earlier release declared for the destination.
func (rt *Runtime) formerStager(destination, origin string) (string, bool) {
	rt.formerMu.RLock()
	defer rt.formerMu.RUnlock()
	permission, ok := rt.former[destination][origin]
	return permission, ok
}
