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
}
