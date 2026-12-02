package delivery

import "fmt"

// Provider is the CI system that builds and signs a service's images (ST-VO51): exactly the hosted CI provider
// (ST-INT01) or Konflux (ST-INT02), and nothing else (ST-VO51-C01).
type Provider string

// The CI providers of ST-VO51.
const (
	GitHubActions = "github-actions"
	Konflux       = "konflux"
)

// ParseProvider reads a CI provider and refuses any text that is not exactly github-actions or konflux, with a
// reason that names the value and the two providers (ST-VO51-C01).
func ParseProvider(text string) (Provider, error) {
	switch text {
	case GitHubActions, Konflux:
		return Provider(text), nil
	}
	return "", fmt.Errorf("the CI provider %q is not %s or %s", text, GitHubActions, Konflux)
}
