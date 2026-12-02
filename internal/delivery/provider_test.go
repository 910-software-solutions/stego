package delivery

import (
	"strconv"
	"strings"
	"testing"
)

func TestProvider(t *testing.T) {
	t.Run("ST-VO51-C01-T A CI provider is exactly github-actions or konflux", func(t *testing.T) {
		for _, text := range []string{"github-actions", "konflux"} {
			if got, err := ParseProvider(text); err != nil || string(got) != text {
				t.Errorf("the provider %q reads as %q, %v", text, got, err)
			}
		}
		for _, text := range []string{"GitHub-Actions", "gitlab", "tekton", "", "konflux "} {
			got, err := ParseProvider(text)
			if err == nil {
				t.Errorf("the provider %q is accepted as %q", text, got)
				continue
			}
			for _, named := range []string{strconv.Quote(text), "github-actions", "konflux"} {
				if !strings.Contains(err.Error(), named) {
					t.Errorf("the reason %q for %q does not name %s", err, text, named)
				}
			}
		}
	})
}
