package command

import (
	"context"
	"errors"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// errForgetConsumer is the error of ForgetViewer and ForgetPerson in a worker that consumes messages: its role has no
// right on the viewers of a row and on the people of a tenant.
var errForgetConsumer = errors.New("command: a worker that consumes messages cannot forget a viewer; let the command that stages the message do it")

// ForgetViewer takes the person off each list of who viewed a row in the tenant of the handle, for a command that
// erases the data of a person (ST-SUP-RP11-LC28). From the commit no list shows the person for a view from before.
// The entries stay until audit.viewers_kept after their last view, and only a caller with the permission
// viewers_after_erasure of the entity reads them. It writes one row, so it takes the same time for each person, and a
// command that runs again changes nothing that a caller sees. In a service with no viewers there is nothing to do. The
// caller names the person with the subject of the entries, which the handle of a request of that person gives as
// Principal().Subject().
func (h *Handle[P]) ForgetViewer(ctx context.Context, person authz.Subject) error {
	s := h.st
	if err := s.enter(); err != nil {
		return err
	}
	defer s.leave()
	switch {
	case person.Type == "" || person.ID == "":
		return errors.New("command: ForgetViewer needs the type and the ID of the person")
	case !s.rt.cfg.Viewers:
		return nil
	case s.mode == modeConsumer:
		return errForgetConsumer
	}
	if err := query.ForgetViewer(ctx, stepExec{s}, s.tenant, person); err != nil {
		return s.fail(ctx, "forget a viewer", err)
	}
	return nil
}

// ForgetPerson erases what the runtime itself keeps of a person in the tenant of the handle, for a command that erases
// the data of a person: it does what ForgetViewer does, and deletes the name and the addresses that the directory of the
// tenant sent. The person must be no member of the tenant any more: with one that is, it gives tenant.ErrStillMember and
// changes nothing. A directory that still gives the person the app sends them again, so they leave there first. A
// command that runs again changes nothing more.
func (h *Handle[P]) ForgetPerson(ctx context.Context, person authz.Subject) error {
	if err := h.forgetRecord(ctx, person); err != nil {
		return err
	}
	return h.ForgetViewer(ctx, person)
}

func (h *Handle[P]) forgetRecord(ctx context.Context, person authz.Subject) error {
	s := h.st
	if err := s.enter(); err != nil {
		return err
	}
	defer s.leave()
	switch {
	case person.Type == "" || person.ID == "":
		return errors.New("command: ForgetPerson needs the type and the ID of the person")
	case s.rt.cfg.DirectorySchema == "":
		return nil
	case s.mode == modeConsumer:
		return errForgetConsumer
	}
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, "forget a person", err)
	}
	err := tenant.ForgetDirectoryUser(ctx, stepQuery{stepExec{s}}, s.rt.cfg.DirectorySchema, s.tenant, person.String())
	if err != nil && !errors.Is(err, tenant.ErrStillMember) {
		return s.fail(ctx, "forget a person", err)
	}
	return err
}
