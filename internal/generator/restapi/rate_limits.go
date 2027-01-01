package restapi

import (
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// rateLimitedDescription is the description of the 429 answer of a request over a rate limit. It gives no number,
// because the deployment may change them (ST-SUP-RC20-OC71).
const rateLimitedDescription = "Too many requests. With the problem code rate.caller_limited, the caller sent more requests than its limit, " +
	"and with rate.tenant_limited, the callers of the tenant did together. The request did nothing and used up no Idempotency-Key: " +
	"send it again, with the same key, after Retry-After. The answer tells nothing of an earlier request with that key"

// rateLimited tells for a router pattern, such as GET /api/v1/todos/{id}, whether a rate limit can refuse a request of
// it: each route of a service whose mode is not none, but one that the declaration leaves unlimited.
func rateLimited(ctx gen.Context, collections map[string]types.Collection) (func(pattern string) bool, error) {
	if ctx.NoRateLimits {
		return func(string) bool { return false }, nil
	}
	unlimited := map[string]bool{}
	for _, c := range ctx.Collections {
		for _, op := range c.Operations {
			if l := c.RateLimitOf(op); l == nil || !l.Unlimited {
				continue
			}
			base, err := collectionBasePath(c, collections)
			if err != nil {
				return nil, err
			}
			routes, err := collectionHTTPRoutes(op, ctx.BasePath+base)
			if err != nil {
				return nil, err
			}
			for _, route := range routes {
				unlimited[route.pattern()] = true
			}
		}
	}
	declared := func(route string, l *types.RouteLimit) {
		if method, target, ok := strings.Cut(route, " "); ok && l != nil && l.Unlimited {
			unlimited[method+" "+ctx.BasePath+target] = true
		}
	}
	for _, c := range ctx.Commands {
		declared(c.Route, c.RateLimit)
	}
	for _, q := range ctx.Queries {
		declared(q.Route, q.RateLimit)
	}
	return func(pattern string) bool { return !unlimited[pattern] }, nil
}

// searchLimitedDescription is the description of the 429 answer of a list whose long resource search got no place.
const searchLimitedDescription = "With the problem code rate.search_limited, other long lists of the caller still run: send the request again after Retry-After"

// addSearchLimited adds the 429 answer of a list that reads the resource search to the responses of an operation
// (ST-SUP-RP11-LC32). addRateLimited comes after it.
func addSearchLimited(responses map[string]openAPIResponse) {
	response := responses["429"]
	if response.Description != "" {
		response.Description += "; or "
	}
	response.Description += searchLimitedDescription
	response.Headers = map[string]openAPIHeader{"Retry-After": {Description: "The seconds after which to send the request again", Schema: openAPISchema{Type: "integer"}}}
	responses["429"] = response
}

// addSearchRefusals adds the refusals of the resource search to the responses of a list of the entity: the 422 answer of a
// guest over their bound (ST-SUP-RP11-LC31) and the 429 answer of addSearchLimited.
func addSearchRefusals(responses map[string]openAPIResponse, tenants *gen.Tenancy, entities []types.Entity, entity string) {
	if tenants != nil && tenants.Guests != nil {
		responses["422"] = openAPIResponse{Description: "Problem share.list_too_large: the caller is a guest of the tenant who may view more than 10,000 entities of the type, or too many of other tenants; read each entity by its ID"}
	}
	if slices.ContainsFunc(entities, func(e types.Entity) bool { return e.Name == entity && searched(tenants, e) }) {
		addSearchLimited(responses)
	}
}

// searched tells whether a list of the entity e can read the rows that the resource search of the provider gives: each
// list of an entity of small expected cardinality does, and each list of a guest (ST-SUP-RP11-LC31).
func searched(tenants *gen.Tenancy, e types.Entity) bool {
	return e.ExpectedCardinality == types.CardinalitySmall || tenants != nil && tenants.Guests != nil && e.ResourceType != ""
}

// addRateLimited adds the 429 answer of a rate limit, with Retry-After, to the responses of an operation, beside a
// declared refusal with that status.
func addRateLimited(responses map[string]openAPIResponse) {
	response := responses["429"]
	if response.Description == "" {
		response.Description = rateLimitedDescription
	} else {
		response.Description += "; or " + rateLimitedDescription
	}
	headers := make(map[string]openAPIHeader, len(response.Headers)+1)
	for name, header := range response.Headers {
		headers[name] = header
	}
	if _, searched := headers["Retry-After"]; !searched {
		headers["Retry-After"] = openAPIHeader{Description: "The seconds after which to send the request again, for the codes rate.caller_limited and rate.tenant_limited",
			Schema: openAPISchema{Type: "integer"}}
	}
	for status, other := range responses {
		// An operation that takes a key describes Idempotency-Kept on each response (ST-SUP-RC30-OC08).
		if _, kept := other.Headers["Idempotency-Kept"]; kept && status != "429" {
			headers["Idempotency-Kept"] = openAPIHeader{Description: "Absent for the codes rate.caller_limited and rate.tenant_limited, because the service kept no key; 1 on a refusal of the operation itself with this status",
				Schema: openAPISchema{Type: "string", Enum: []string{"1"}}}
		}
	}
	response.Headers = headers
	responses["429"] = response
}
