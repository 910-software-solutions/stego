package compiler

import (
	"bytes"
	"regexp"
	"testing"
)

func TestActivityWiring(t *testing.T) {
	t.Run("ST-SUP-RC28-OC10-T07 The runtime wiring tells the runtime that the service serves activity only when a collection does", func(t *testing.T) {
		served, err := renderRuntimeWiring(runtimeWiringData{Activity: true})
		if err != nil {
			t.Fatal(err)
		}
		if n := len(regexp.MustCompile(`\bActivity:\s+true,`).FindAll(served, -1)); n != 1 {
			t.Errorf("the wiring of a service that serves activity states it %d times, want once", n)
		}
		plain, err := renderRuntimeWiring(runtimeWiringData{})
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(plain, []byte("Activity")) {
			t.Error("the wiring of a service that serves no activity names it, so the generated code of each existing service changes")
		}
	})

	t.Run("ST-SUP-RP11-LC28-T11 The runtime wiring gives the runtime the time that the viewers are kept only when a collection serves them", func(t *testing.T) {
		served, err := renderRuntimeWiring(runtimeWiringData{ViewersKeptDays: 30})
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`\bViewersKept:\s+30 \* 24 \* time\.Hour,`).Match(served) {
			t.Error("the wiring of a service that serves viewers for 30 days does not state it")
		}
		plain, err := renderRuntimeWiring(runtimeWiringData{})
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(plain, []byte("ViewersKept")) {
			t.Error("the wiring of a service that serves no viewers names them, so the generated code of each existing service changes")
		}
	})
}
