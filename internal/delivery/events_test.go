package delivery

import "testing"

func TestPipelineWrittenEvent(t *testing.T) {
	t.Run("ST-STD-TRUST-R06-T03 Delivery pipeline written comes from the CI file in the service's sources", func(t *testing.T) {
		for _, provider := range []string{GitHubActions, Konflux} {
			_, data := pipelineOf(t, provider, firstPins)
			event, err := PipelineWrittenIn(provider, data)
			if err != nil {
				t.Fatalf("%s: %v", provider, err)
			}
			if event != (PipelineWritten{Provider: provider, Pipeline: firstPins[provider].Pipeline}) {
				t.Fatalf("%s: the CI file gave %+v, want the provider and the pipeline %s", provider, event, firstPins[provider].Pipeline)
			}
			if _, err := PipelineWrittenIn(provider, append([]byte("extra: true\n"), data...)); err == nil {
				t.Fatalf("%s: a CI file that is not in the shape STEGO writes gave an event", provider)
			}
		}
	})
}
