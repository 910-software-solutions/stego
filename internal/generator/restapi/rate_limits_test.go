package restapi

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/910-software-solutions/stego/internal/types"
)

func TestRateLimitedOperations(t *testing.T) {
	document := func(t *testing.T, none bool, command, list *types.RouteLimit) (*openapi3.T, []byte) {
		t.Helper()
		ctx := routesContext()
		ctx.NoRateLimits = none
		ctx.Commands = slices.Clone(ctx.Commands)
		ctx.Commands[0].RateLimit = command
		ctx.Collections = slices.Clone(ctx.Collections)
		ctx.Collections[0].RateLimits = map[string]*types.RouteLimit{"list": list}
		if list == nil {
			ctx.Collections[0].RateLimits = nil
		}
		data, err := new(Generator).OpenAPIDocument(onRuntime(ctx))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := openapi3.NewLoader().LoadFromData(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.Validate(context.Background()); err != nil {
			t.Fatalf("the document is not valid OpenAPI: %v", err)
		}
		return doc, data
	}
	// limited gives each operation with the 429 answer of the rate limits, and each with none. The addition of a sign-in has
	// a limit of its own, which counts the changes of the account and which no mode takes away.
	limited := func(t *testing.T, doc *openapi3.T) (with, without []string) {
		t.Helper()
		for path, item := range doc.Paths.Map() {
			for method, op := range item.Operations() {
				response := op.Responses.Value("429")
				// The refusal of an account that added too many sign-ins is no answer of a rate limit of the service.
				if response == nil || strings.Contains(*response.Value.Description, "account.sign_in_changes_limit") && !strings.Contains(*response.Value.Description, "rate.") {
					without = append(without, method+" "+path)
					continue
				}
				description := *response.Value.Description
				if strings.Contains(description, "account.sign_in_changes_limit") && !strings.Contains(description, "rate.") && strings.HasSuffix(path, "/my-account/sign-ins") {
					without = append(without, method+" "+path)
					continue
				}
				with = append(with, method+" "+path)
				if !strings.Contains(description, "rate.caller_limited") || !strings.Contains(description, "rate.tenant_limited") || response.Value.Headers["Retry-After"] == nil {
					t.Errorf("the 429 answer of %s %s is %q with the headers %v", method, path, description, response.Value.Headers)
				}
			}
		}
		return with, without
	}

	t.Run("ST-SUP-RC20-OC71-T01 Each operation has the 429 answer with its codes and Retry-After, and the document states no number", func(t *testing.T) {
		number := &types.RouteLimit{Caller: &types.RateLimit{Rate: "4711/h", Burst: "815"}}
		doc, data := document(t, false, number, number)
		with, without := limited(t, doc)
		if len(with) < 5 || len(without) != 0 {
			t.Errorf("%d operations have the 429 answer and these do not: %q", len(with), without)
		}
		if regexp.MustCompile("4711|815").Match(data) {
			t.Error("the document states a number of a limit")
		}
	})

	t.Run("ST-SUP-RC20-OC71-T02 An unlimited route has no such answer, and with the mode none no operation has it", func(t *testing.T) {
		unlimited := &types.RouteLimit{Unlimited: true, Reason: "the gateway limits it"}
		doc, _ := document(t, false, unlimited, unlimited)
		with, without := limited(t, doc)
		if len(with) < 3 || len(without) != 2 {
			t.Errorf("the operations %q have the 429 answer and %q do not, want the command and the list without it", with, without)
		}
		doc, _ = document(t, true, nil, nil)
		if with, _ := limited(t, doc); len(with) != 0 {
			t.Errorf("with the mode none, the operations %q have the 429 answer", with)
		}
	})

	t.Run("ST-SUP-RC20-OC71-T03 A list of an entity of small expected cardinality, and a query that reads one, state the answer of the long lists, also with the mode none", func(t *testing.T) {
		for _, none := range []bool{false, true} {
			ctx := routesContext()
			ctx.NoRateLimits = none
			ctx.Entities = slices.Clone(ctx.Entities)
			read := ctx.Queries[0].Reads[0]
			for i := range ctx.Entities {
				if ctx.Entities[i].Name == read {
					ctx.Entities[i].ExpectedCardinality = types.CardinalitySmall
				}
			}
			data, err := new(Generator).OpenAPIDocument(onRuntime(ctx))
			if err != nil {
				t.Fatal(err)
			}
			doc, err := openapi3.NewLoader().LoadFromData(data)
			if err != nil {
				t.Fatal(err)
			}
			for path, item := range doc.Paths.Map() {
				for method, op := range item.Operations() {
					want := false
					for _, q := range ctx.Queries {
						want = want || method+" "+path == "GET "+ctx.BasePath+q.Route[len("GET "):] && slices.Contains(q.Reads, read)
					}
					for _, c := range ctx.Collections {
						want = want || method == "GET" && c.Entity == read && op.OperationID == "list"+strings.ToUpper(c.Name[:1])+c.Name[1:]
					}
					response := op.Responses.Value("429")
					got := response != nil && strings.Contains(*response.Value.Description, "rate.search_limited")
					if got != want || got && response.Value.Headers["Retry-After"] == nil {
						t.Errorf("with the mode none %t, %s %s states the answer: %t, want %t", none, method, path, got, want)
					}
					if got && strings.Contains(*response.Value.Description, "rate.caller_limited") == none {
						t.Errorf("with the mode none %t, the answer of %s %s is %q", none, method, path, *response.Value.Description)
					}
				}
			}
		}
	})
}
