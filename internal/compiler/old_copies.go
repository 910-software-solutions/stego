package compiler

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// OldCopiesRule is the rule of the warning of a field that becomes personal while old copies of its values stay.
const OldCopiesRule = "ST-GEN-UC14-R06"

// BaseWarning is one warning of the check against the base: the head can run beside the base, and the author must
// know what the message says.
type BaseWarning struct {
	Rule    string `json:"rule"`
	Entity  string `json:"entity"`
	Field   string `json:"field"`
	Message string `json:"message"`
	// Stores is each store that can still hold an old value of the field, with how long it does. It is empty for
	// a warning that is not about old values.
	Stores []OldCopy `json:"stores"`
}

// OldCopy is a store that can hold an old value of a field, and its retention.
type OldCopy struct {
	Store     string `json:"store"`
	Retention string `json:"retention"`
}

// defaultAuditRetention and defaultAnswerRetention are the retentions of a declaration that states none: the default
// of the setting retention_months of the component audit-log, and of the component idempotency.
const (
	defaultAuditRetention  = "13 months"
	defaultAnswerRetention = "24h"
)

// oldCopyWarnings gives a warning for each field that the base declares public and the head declares pii or secret
// (ST-GEN-UC14-R06). A release protects only the values that it writes itself: each copy that a release before it
// wrote stays until the retention of its store ends. A field that a rename moves is the field of its name before.
func oldCopyWarnings(base, head *types.ServiceDeclaration) []BaseWarning {
	var warnings []BaseWarning
	for _, entity := range head.Entities {
		at := slices.IndexFunc(base.Entities, func(e types.Entity) bool { return e.Name == entity.Name })
		if at < 0 {
			continue
		}
		before := base.Entities[at]
		for _, field := range entity.Fields {
			if field.Public() {
				continue
			}
			name := field.Name
			if !slices.ContainsFunc(before.Fields, func(f types.Field) bool { return f.Name == name }) {
				for _, change := range head.SchemaChanges {
					if change.Kind == "rename" && change.Entity == entity.Name && change.Field == field.Name {
						name = change.From
					}
				}
			}
			old := slices.IndexFunc(before.Fields, func(f types.Field) bool { return f.Name == name })
			if old < 0 || !before.Fields[old].Public() {
				continue
			}
			events := before.Events != nil && slices.Contains(before.Events.Fields, name)
			stores := oldCopies(base, head, events)
			lines := make([]string, len(stores))
			for i, s := range stores {
				lines[i] = s.Store + ": " + s.Retention
			}
			warnings = append(warnings, BaseWarning{Rule: OldCopiesRule, Entity: entity.Name, Field: field.Name, Stores: stores,
				Message: fmt.Sprintf("the field was public in the base and is %s now. STEGO protects only the values that the new release writes; each old value stays in these stores for this long: %s",
					field.Sensitivity, strings.Join(lines, "; "))})
		}
	}
	return warnings
}

// oldCopies gives the stores that can hold an old value of a field that was public, with the longer of the retentions
// of the base and the head where a declaration states them.
func oldCopies(base, head *types.ServiceDeclaration, events bool) []OldCopy {
	audit, answers := auditRetention(head), answerRetention(head)
	if before := auditRetention(base); before != audit {
		audit += " (the base: " + before + ")"
	}
	if before := answerRetention(base); before != answers {
		answers += " (the base: " + before + ")"
	}
	stores := []OldCopy{
		{"the audit rows (audit_event)", audit},
		{"the audit sink", audit + " in the default sink, stego_audit_sink.entries; as long as its own system keeps them in an HTTPS sink"},
		{"the outbox (stego_outbox.messages)", "7 days after the delivery of a message; until a person resolves it for a parked one"},
		{"the stored answers (idempotency_keys)", answers},
	}
	if events {
		stores = append(stores, OldCopy{"the change events that carry the field", "the retention of the topic, and as long as each consumer keeps its copy"})
	}
	return append(stores,
		OldCopy{"the WAL", "until the server uses the file again, and the retention of the WAL archive"},
		OldCopy{"the backups and the snapshots of the disk", "their own retention"})
}

// auditRetention gives the retention of the audit rows as the declaration states it: audit.retention, else the setting
// retention_months of the component audit-log.
func auditRetention(service *types.ServiceDeclaration) string {
	if service.Audit != nil && service.Audit.Retention != "" {
		return service.Audit.Retention
	}
	if settings, ok := service.Overrides["audit-log"].(map[string]any); ok && settings["retention_months"] != nil {
		return fmt.Sprintf("%v months", settings["retention_months"])
	}
	return defaultAuditRetention
}

// answerRetention gives the retention of the stored answers.
func answerRetention(service *types.ServiceDeclaration) string {
	if service.Idempotency != nil && service.Idempotency.Retention != "" {
		return service.Idempotency.Retention
	}
	return defaultAnswerRetention
}
