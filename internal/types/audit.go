package types

import (
	"regexp"
	"strconv"
)

// Audit is the audit setting of a declaration (ST-DECL-EN10): how the service records what happened. A
// declaration that omits it gets audit at level change, with a SHA-256 chain and an anchor.
type Audit struct {
	// Enabled says whether audit is on. Omitted means on; off needs a reason.
	Enabled *bool `yaml:"enabled,omitempty"`
	// Sink is the port binding that the audit records are copied to through the outbox.
	Sink string `yaml:"sink,omitempty"`
	// Retention is how long the local audit partitions are kept, such as 13 months.
	Retention string `yaml:"retention,omitempty"`
	// Level is metadata or change. Omitted means change.
	Level string `yaml:"level,omitempty"`
	// Reason is why audit is off.
	Reason string `yaml:"reason,omitempty"`
	// PII is redact or keep. Omitted means redact.
	PII string `yaml:"pii,omitempty"`
	// ViewersKept is for how many days after the last view an entry of the viewers stays, such as 90 days. Omitted
	// means DefaultViewersKeptDays.
	ViewersKept string `yaml:"viewers_kept,omitempty" json:",omitempty"`
}

// On tells whether the audit is on: a declaration that omits it, or that omits Enabled, has it on (ST-DECL-EN10).
func (a *Audit) On() bool { return a == nil || a.Enabled == nil || *a.Enabled }

// DefaultViewersKeptDays is the Viewers kept of a declaration that states none, and MaxViewersKeptDays the longest
// one (ST-DECL-EN10, ST-DECL-INV123).
const (
	DefaultViewersKeptDays = 90
	MaxViewersKeptDays     = 400
)

// viewersKeptText is the grammar of Viewers kept: a whole number of days.
var viewersKeptText = regexp.MustCompile(`^([1-9][0-9]{0,2}) days?$`)

// ViewersKeptDays gives Viewers kept in days, and false for a text that is not a whole number of 1 to
// MaxViewersKeptDays days.
func (a *Audit) ViewersKeptDays() (int, bool) {
	if a == nil || a.ViewersKept == "" {
		return DefaultViewersKeptDays, true
	}
	m := viewersKeptText.FindStringSubmatch(a.ViewersKept)
	if m == nil {
		return 0, false
	}
	days, err := strconv.Atoi(m[1])
	return days, err == nil && days <= MaxViewersKeptDays
}
