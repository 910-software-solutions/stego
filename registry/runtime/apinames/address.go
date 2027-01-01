package apinames

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/apiversion"
)

// Route is one operation at an earlier address of a collection, which the API still serves.
type Route struct {
	// Old is the pattern of the operation at the old address, such as "GET /api/v1/orders/{id}", and New the path of
	// its present address with the same wildcards.
	Old, New string
	// Address is the path of the collection at the old address, with its wildcards.
	Address string
	// Last is the last major version of the API that has the operation at this address, or 0 when each version has it.
	Last int
}

type sent struct{ address, path string }

type sentKey struct{}

// Door passes a request to an old address on to the present one, before every other part of the service. So each
// operation has one route inside, with one permission, one limit and one handler, whatever address the client uses.
// other are the patterns of the service that a request to an old address could mean too: a more exact one of them wins,
// as in http.ServeMux. The answer names the present address in a Link header of the relation successor-version.
func Door(routes []Route, other []string) func(http.Handler) http.Handler {
	mux, old := http.NewServeMux(), map[string]Route{}
	nothing := func(http.ResponseWriter, *http.Request) {}
	for _, pattern := range other {
		mux.HandleFunc(pattern, nothing)
	}
	for _, route := range routes {
		mux.HandleFunc(route.Old, nothing)
		old[route.Old] = route
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, pattern := mux.Handler(r)
			route, found := old[pattern]
			if !found || route.Last != 0 && !apiversion.Shows(r.Context(), route.Last) {
				next.ServeHTTP(w, r)
				return
			}
			_, oldPath, _ := strings.Cut(route.Old, " ")
			path, ok := present(oldPath, route.New, r.URL.EscapedPath())
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			plain, err := url.PathUnescape(path)
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Add("Link", "<"+apiversion.InVersion(r.Context(), path)+`>; rel="successor-version"`)
			at := r.WithContext(context.WithValue(r.Context(), sentKey{}, sent{address: route.Address, path: apiversion.Path(r)}))
			address := *r.URL
			address.Path, address.RawPath = plain, path
			at.URL = &address
			next.ServeHTTP(w, at)
		})
	}
}

// present gives the path of the pattern to with the wildcards that the path has in the pattern from. Each wildcard is
// one segment, and stays escaped as the client sent it.
func present(from, to, path string) (string, bool) {
	want, got := strings.Split(from, "/"), strings.Split(path, "/")
	if len(want) != len(got) {
		return "", false
	}
	values := map[string]string{}
	for i, segment := range want {
		if strings.HasPrefix(segment, "{") {
			values[segment] = got[i]
			continue
		}
		if plain, err := url.PathUnescape(got[i]); err != nil || plain != segment {
			return "", false
		}
	}
	out := strings.Split(to, "/")
	for i, segment := range out {
		if strings.HasPrefix(segment, "{") {
			out[i] = values[segment]
		}
	}
	return strings.Join(out, "/"), true
}

// Address gives the old address that the client used, as Route.Address has it, or "" at the present one.
func Address(ctx context.Context) string {
	at, _ := ctx.Value(sentKey{}).(sent)
	return at.address
}

// Path gives the path of the request as the client sent it.
func Path(r *http.Request) string {
	if at, old := r.Context().Value(sentKey{}).(sent); old {
		return at.path
	}
	return apiversion.Path(r)
}
