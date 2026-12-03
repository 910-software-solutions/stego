package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestStartStageLines proves that main logs the duration of each stage of the start, process.init first, once the
// server listens, and the time from the start of the process to the listener.
func TestStartStageLines(t *testing.T) {
	t.Run("ST-SUP-RP03-LC16-T14 main logs the duration of each stage of the start once the server listens", checkStartStageLines)
}

func checkStartStageLines(t *testing.T) {
	// main sets the time at which it began as its first statement.
	stegoMainStarted = time.Now()
	stegoStartMarks = nil
	stegoStartStage("component.api.constructor[0]")
	time.Sleep(20 * time.Millisecond)
	stegoStartStage("http.listen")
	var out bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	stegoLogStartStages(context.Background())
	slog.SetDefault(before)
	var stages []string
	took := map[string]float64{}
	var total float64
	completed := 0
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("the line %q is not JSON: %v", line, err)
		}
		duration, ok := record["duration_ms"].(float64)
		if !ok || duration < 0 {
			t.Fatalf("the line %s has no duration", line)
		}
		switch record["event.name"] {
		case "service.start.stage":
			name, _ := record["stage"].(string)
			stages = append(stages, name)
			took[name] = duration
		case "service.start.completed":
			completed++
			total = duration
		default:
			t.Fatalf("the line %s has another event", line)
		}
	}
	want := []string{"startup", "component.api.constructor[0]", "http.listen"}
	if runtime.GOOS == "linux" {
		want = append([]string{"process.init"}, want...)
	}
	if strings.Join(stages, ",") != strings.Join(want, ",") || completed != 1 {
		t.Fatalf("the stage lines name %v and %d lines service.start.completed, want %v and 1", stages, completed, want)
	}
	if took["component.api.constructor[0]"] < 20 {
		t.Fatalf("the stage of 20ms took %vms", took["component.api.constructor[0]"])
	}
	var sum float64
	for _, d := range took {
		sum += d
	}
	if total+0.5 < sum {
		t.Fatalf("the total %vms is less than the sum of the stages %vms", total, sum)
	}
	if runtime.GOOS == "linux" {
		age, ok := stegoProcessAge()
		if !ok || age <= 0 || age > time.Hour {
			t.Fatalf("the age of the process is %v (%v)", age, ok)
		}
	}
}
