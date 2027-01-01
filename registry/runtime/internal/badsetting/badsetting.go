// Package badsetting gives the error of a setting of the process that a package of the runtime library refuses at the
// start, with what the failure record of the process names: the fault class, the setting as the object, and the
// remedy. It holds no value of the setting. The packages modes, otel, tracing and auditsink use it; the service
// runtime has its own, service.SettingError, which also names the stage.
package badsetting

import "strings"

// Class is the fault class of a refused setting, the same as service.SettingFault.
const Class = "setting"

type setting struct{ variable, problem, text string }

// New gives the error with the text text of the setting variable, whose fault problem tells, such as "must be
// debug, info, warn or error". Each is a fixed text.
func New(variable, problem, text string) error {
	return &setting{variable: variable, problem: problem, text: text}
}

func (e *setting) Error() string       { return e.text }
func (e *setting) FaultClass() string  { return Class }
func (e *setting) FaultObject() string { return strings.ToLower(e.variable) }
func (e *setting) FaultRemedy() string {
	return "the setting " + e.variable + " " + e.problem + ": correct it, then start the process again"
}
func (e *setting) CauseClass() string { return "invalid_setting" }
