package declaration

import (
	"strings"
	"time"
)

// acceptanceDate is the form of the date of an experimental acceptance and of the sunset of a component
// (ST-DECL-EN07).
const acceptanceDate = "2006-01-02"

// AcceptanceOutlivesSunset enforces ST-DECL-INV15: an acceptance date must not be later than the sunset date of the
// component it accepts. It gives true when until, the accepted_until of the acceptance, and sunset, the sunset that
// the registry states for the component, are both dates and until is later than sunset. An acceptance until the
// sunset day itself holds. A date that is not a date is a fault of another rule, so it gives false here.
func AcceptanceOutlivesSunset(until, sunset string) bool {
	accepted, err := time.Parse(acceptanceDate, until)
	if err != nil {
		return false
	}
	end, err := time.Parse(acceptanceDate, sunset)
	if err != nil {
		return false
	}
	return accepted.After(end)
}

// The lapses of an experimental acceptance that AcceptanceLapse gives.
const (
	// LapseNoDate is an acceptance that gives no date accepted_until, so it would never run out (ST-DECL-INV14).
	LapseNoDate = "no date"
	// LapseRunOut is an acceptance whose date is not a date, or has run out (ST-DECL-INV16).
	LapseRunOut = "run out"
	// LapseNoReason is an acceptance that gives no reason, so a reader cannot judge the risk (ST-DECL-INV14).
	LapseNoReason = "no reason"
)

// AcceptanceLapse enforces ST-DECL-INV14 and ST-DECL-INV16 on one experimental acceptance of a component that is not
// ga: it gives "" when the acceptance holds at now, and else what it lacks. An acceptance holds when it gives a date,
// in the form YYYY-MM-DD, and a reason that is not blank, and now is no later than the end of that date in UTC,
// whatever the time zone of now or of the machine.
func AcceptanceLapse(until, reason string, now time.Time) string {
	switch {
	case until == "":
		return LapseNoDate
	case !isAcceptanceDate(until) || until < now.UTC().Format(acceptanceDate):
		return LapseRunOut
	case strings.TrimSpace(reason) == "":
		return LapseNoReason
	}
	return ""
}

// isAcceptanceDate tells if text is a date in the form of an acceptance.
func isAcceptanceDate(text string) bool {
	_, err := time.Parse(acceptanceDate, text)
	return err == nil
}
