package compiler

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// sentDestination is one outbox destination of the service with its senders by name, each with the permission that a
// consuming worker decides for a message of it.
type sentDestination struct {
	Destination, Worker string
	Senders             map[string]string
}

// senders finds who sends to each destination, for the record that the migration job keeps of an environment: a job
// that no command, worker or subscription sends to retires, and only then can a release take it out.
func (d *runtimeWiringData) senders(svc *types.ServiceDeclaration) {
	sent := map[string]map[string]string{}
	add := func(destination, name, permission string) {
		if sent[destination] == nil {
			sent[destination] = map[string]string{}
		}
		sent[destination][name] = permission
	}
	feeds := len(svc.Collections) > 0
	for _, c := range svc.Commands {
		feeds = feeds || len(c.Writes) > 0
		for _, e := range c.Effects {
			add(e.Destination, c.Name, c.Permission)
		}
	}
	for _, w := range svc.Workers {
		feeds = feeds || len(w.Writes) > 0
		for _, e := range w.Effects {
			add(e.Destination, w.Name, w.Permission)
		}
	}
	consumed := map[string]bool{}
	for _, w := range svc.Workers {
		destination, ok := strings.CutPrefix(w.Trigger, "consumes ")
		if !ok {
			continue
		}
		consumed[destination] = true
		for _, s := range svc.Subscriptions {
			if s.Name == destination {
				// The inbox of a subscription sends with the worker's own service account (ST-SUP-RC35-OC16).
				add(destination, s.Name, w.Permission)
			}
		}
		d.Jobs = append(d.Jobs, sentDestination{Destination: destination, Worker: w.Name, Senders: sent[destination]})
	}
	for _, destination := range slices.Sorted(maps.Keys(sent)) {
		if !consumed[destination] {
			d.Effects = append(d.Effects, sentDestination{Destination: destination, Senders: sent[destination]})
		}
	}
	d.RuntimeSends = fmt.Sprintf("name == %q", "audit-sink")
	if feeds {
		d.RuntimeSends += fmt.Sprintf(" || name == %q", "kafka")
	}
}
