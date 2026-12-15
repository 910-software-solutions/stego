package main

import "testing"

// fillDebugLog is the check of TestFillDebugLog in the module of the generated service, with the ID of the test record
// it proves.
const fillDebugLog = "ST-EXT-UC01-R06-T01 A fill's standard logger output reaches standard error only, and no signal"

// TestFillDebugLog makes policy.go of untested-fill of ST-EXT-TD01 write one line with log.Printf and one with
// slog.Info, qualifies it as a service author does, binds it at before_create of org-users, and generates and builds
// the service. It then runs the check of testdata/generated_service/check/debug_log_test.go: the service runs with a
// local OTLP receiver as its collector and STEGO_PROBE_CONSOLE=json and gets one create request (ST-EXT-UC01-R06).
// Only the running service shows where its output goes.
func TestFillDebugLog(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p := newFillProject(t)
	// The helpers of the check send each request under the base path of ST-DECL-TD02.
	p.declarationExtra = "base_path: /api/todo/v1\n"
	p.replace(t, "fills/untested-fill/policy.go", "import (\n\t\"context\"\n", "import (\n\t\"context\"\n\t\"log\"\n\t\"log/slog\"\n")
	p.replace(t, "fills/untested-fill/policy.go", "\treturn &slots.SlotResult{Ok: true}, nil\n",
		"\tsku := \"SKU-7731\"\n\tlog.Printf(\"reserve failed for %s\", sku)\n\tslog.Info(\"reserve failed\", \"sku\", sku)\n\treturn &slots.SlotResult{Ok: true}, nil\n")
	p.bind(t, slotBinding{"untested-fill", "before_create", "org-users"})
	// no-tests-fill of ST-EXT-TD01 gets no evidence, so stego test exits non-zero for it and records the rest.
	p.unproved(t, "listed-ssh", "no-tests-fill")
	p.must(t, "listed-ssh", "fill", "sign", "untested-fill")
	p.must(t, "listed-ssh", "apply")
	// The helpers of the checks are in fingerprint_test.go, which the check takes too.
	output, runErr := runServiceCheck(t, p.dir, "TestFillDebugLog", "fingerprint_test.go", "debug_log_test.go")
	t.Run(fillDebugLog, func(t *testing.T) { checkPassed(t, output, runErr, "TestFillDebugLog", fillDebugLog) })
}
