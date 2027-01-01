package declaration

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/internal/types"
)

func commandPath(i int) string { return fmt.Sprintf("commands[%d]", i) }

// validateCommandNames checks that each command's name is unique in the declaration (ST-DECL-INV37).
func validateCommandNames(commands []types.Command) []ValidationError {
	var faults []ValidationError
	first := map[string]int{}
	for i, command := range commands {
		if command.Name == "" {
			faults = append(faults, ValidationError{Category: "command", Rule: "command-name", Path: commandPath(i) + ".name", Message: "the command has no name; give it a name that is unique in the declaration"})
			continue
		}
		if j, used := first[command.Name]; used {
			faults = append(faults, ValidationError{Category: "command", Rule: "command-name", Path: commandPath(i) + ".name", Found: command.Name, Message: fmt.Sprintf("the command name %q is used twice, by %s and %s; give each command its own name", command.Name, commandPath(j), commandPath(i))})
			continue
		}
		first[command.Name] = i
	}
	return faults
}

// validateCommandWrites checks that each command names at least one entity it writes, only entities that the
// declaration declares in its writes and its reads, and no entity in both lists (ST-DECL-INV38, decision ST-SUP-Q257
// (a)). Reads may be empty.
func validateCommandWrites(commands []types.Command, entities []types.Entity) []ValidationError {
	var faults []ValidationError
	for i, command := range commands {
		path := commandPath(i)
		faults = append(faults, entityFaults("command", command.Name, path, "writes", command.Writes, entities)...)
		if len(command.Reads) > 0 {
			faults = append(faults, entityFaults("command", command.Name, path, "reads", command.Reads, entities)...)
		}
		for j, name := range command.Reads {
			if contains(command.Writes, name) {
				faults = append(faults, ValidationError{Category: "command", Rule: "command-reads", Path: fmt.Sprintf("%s.reads[%d]", path, j), Found: name,
					Message: fmt.Sprintf("command %q names the entity %q in both writes and reads; a command that writes an entity reads it through its repository, so name it in one list only (ST-DECL-INV38)", command.Name, name)})
			}
			if slices.Index(command.Reads, name) != j {
				faults = append(faults, ValidationError{Category: "command", Rule: "command-reads", Path: fmt.Sprintf("%s.reads[%d]", path, j), Found: name,
					Message: fmt.Sprintf("command %q names the entity %q twice in reads; name it once (ST-DECL-INV38)", command.Name, name)})
			}
		}
	}
	return faults
}

// validateCommandFill checks that each command names exactly one fill and that the fill implements the command
// slot (ST-DECL-INV39).
func validateCommandFill(commands []types.Command, facts Facts) []ValidationError {
	var faults []ValidationError
	for i, command := range commands {
		faults = append(faults, fillFault("command", command.Name, commandPath(i), command.Fill, CommandSlot, facts)...)
	}
	return faults
}

// treeRemovalDestination and treeRemovalWorker are the outbox destination of the rows below a deleted row of a tree,
// and the name of the runs of its worker (TreeRemovalDestination and TreeRemovalWorker of registry/runtime/command).
const (
	treeRemovalDestination = "command.tree-removals"
	treeRemovalWorker      = "tree-removal"
	// trashPurgeWorker is command.TrashPurgeWorker of the runtime: the job that deletes the rows whose time in the trash
	// has ended.
	trashPurgeWorker = "trash-purge"
	// cleanupDestination is the outbox destination of the relationships of removed rows (CleanupDestination of
	// registry/runtime/authz).
	cleanupDestination = "authz.cleanup"
)

// reservedDestinations are the outbox destinations that no effect may name: a relationship tuple goes only through
// the authorization handle, an audit row only through the audit runtime, and the removal of the rows below a row of a
// tree only through the delete of the row.
var reservedDestinations = map[string]bool{"authz": true, "audit": true, treeRemovalDestination: true, cleanupDestination: true}

// validateCommandEffects checks each effect of each command (ST-DECL-INV42): its destination is one that an active
// component declares or that a worker of the declaration consumes, it is not authz or audit, and its effect name is
// unique in the command; and, when the declaration binds authorization and a worker consumes the destination, the
// command's resource type is the consuming worker's.
func validateCommandEffects(service *types.ServiceDeclaration, facts Facts) []ValidationError {
	var faults []ValidationError
	for i, command := range service.Commands {
		faults = append(faults, effectFaults("command", command.Name, commandPath(i), command.Effects, "", facts)...)
		if service.Authorization != nil {
			faults = append(faults, stagingTypeFaults("command", command.Name, commandPath(i), command.ResourceType, command.Effects, service.Workers)...)
		}
	}
	return faults
}

// effectFaults checks the effects of one command or worker. own is the destination that a worker consumes itself,
// which it may not stage for; a command has none.
func effectFaults(kind, name, path string, effects []types.Effect, own string, facts Facts) []ValidationError {
	rule := kind + "-effect"
	known := map[string]bool{}
	for destination := range facts.Destinations {
		known[destination] = true
	}
	var faults []ValidationError
	seen := map[string]bool{}
	for i, effect := range effects {
		at := fmt.Sprintf("%s.effects[%d]", path, i)
		switch {
		case effect.Destination == "" || effect.Name == "":
			faults = append(faults, ValidationError{Category: kind, Rule: rule, Path: at, Found: effect.String(), Message: fmt.Sprintf("%s %q has the effect %q with no destination or no name; give both", kind, name, effect.String())})
		case reservedDestinations[effect.Destination]:
			faults = append(faults, ValidationError{Category: kind, Rule: rule, Path: at + ".destination", Found: effect.Destination, Message: fmt.Sprintf("%s %q stages the effect %q for %s, which is not an effect: a relationship goes only through the authorization handle, an audit row only through the audit runtime, and the removal of the rows of a tree only through the delete of their root", kind, name, effect.String(), effect.Destination)})
		case own != "" && effect.Destination == own:
			faults = append(faults, ValidationError{Category: kind, Rule: rule, Path: at + ".destination", Found: effect.Destination, Message: fmt.Sprintf("%s %q stages the effect %q for the destination it consumes itself; stage it for another destination", kind, name, effect.String())})
		case !known[effect.Destination]:
			faults = append(faults, ValidationError{Category: kind, Rule: rule, Path: at + ".destination", Found: effect.Destination, Allowed: sortedNames(known), Message: fmt.Sprintf("%s %q stages the effect %q for the destination %q, which no active component declares and no worker consumes", kind, name, effect.String(), effect.Destination)})
		}
		if effect.Name != "" {
			if seen[effect.Name] {
				faults = append(faults, ValidationError{Category: kind, Rule: rule, Path: at + ".name", Found: effect.Name, Message: fmt.Sprintf("%s %q names the effect %q twice; each effect name is part of an outgoing idempotency key, so it must be unique in the %s", kind, name, effect.Name, kind)})
			}
			seen[effect.Name] = true
		}
	}
	return faults
}

// operationRoute is one command or query route, with the place that declares it.
type operationRoute struct {
	kind, name, path, route string
	lastVersion             int
}

// validateOperationRoutes checks that each command declares a route with POST and each query a route with GET, that
// each route is a valid pattern under the base path, and that no two of them conflict (ST-DECL-INV47). A query whose
// method is a server stream is served over gRPC only and declares no route: validateGRPCMethods refuses its route
// (ST-DECL-INV73), so this check passes it by. The compile check holds them against the routes of the active
// components too.
func validateOperationRoutes(service *types.ServiceDeclaration, facts Facts) []ValidationError {
	var routes []operationRoute
	for i, command := range service.Commands {
		routes = append(routes, operationRoute{"command", command.Name, commandPath(i) + ".route", command.Route, command.LastVersion})
	}
	streams := QueryStreams(service, facts)
	for i, query := range service.Queries {
		if streams[query.Name] || query.Route == "" && query.Method != "" && facts.GRPCMethods == nil && facts.ComponentsUnresolved {
			// A stream query, or a query whose method is not known while the component set did not resolve.
			continue
		}
		routes = append(routes, operationRoute{"query", query.Name, queryPath(i) + ".route", query.Route, query.LastVersion})
	}
	var faults []ValidationError
	mux := http.NewServeMux()
	for _, r := range routes {
		method := map[string]string{"command": http.MethodPost, "query": http.MethodGet}[r.kind]
		if r.route == "" {
			faults = append(faults, ValidationError{Category: r.kind, Rule: "operation-route", Path: r.path, Message: fmt.Sprintf("%s %q declares no route; give it a route such as %s /path", r.kind, r.name, method)})
			continue
		}
		verb, routePath, _ := strings.Cut(r.route, " ")
		if verb != method {
			faults = append(faults, ValidationError{Category: r.kind, Rule: "operation-route", Path: r.path, Found: r.route, Allowed: []string{method}, Message: fmt.Sprintf("%s %q has the route %q; a %s is served with the method %s", r.kind, r.name, r.route, r.kind, method)})
			continue
		}
		if !strings.HasPrefix(routePath, "/") {
			faults = append(faults, ValidationError{Category: r.kind, Rule: "operation-route", Path: r.path, Found: r.route, Message: fmt.Sprintf("%s %q has the route %q, whose path does not start with /", r.kind, r.name, r.route)})
			continue
		}
		if segment := partWildcard(routePath); segment != "" {
			// The HTTP multiplexer takes a wildcard only as a whole segment, so the AIP custom method form
			// {id}:verb is not served (walkthrough 7).
			faults = append(faults, ValidationError{Category: r.kind, Rule: "operation-route", Path: r.path, Found: r.route, Message: fmt.Sprintf("%s %q has the route %q, whose segment %q holds a wildcard and more; a wildcard {name} must be a whole segment of the path, so give the verb its own segment, such as %s %s", r.kind, r.name, r.route, segment, method, strings.ReplaceAll(routePath, "}:", "}/"))})
			continue
		}
		if err := registerRoute(mux, OperationPattern(types.VersionBase(service.BasePath, r.lastVersion), r.route)); err != nil {
			faults = append(faults, ValidationError{Category: r.kind, Rule: "operation-route", Path: r.path, Found: r.route, Message: fmt.Sprintf("%s %q has the route %q: %v", r.kind, r.name, r.route, err)})
		}
	}
	return faults
}

// partWildcard gives the first segment of the path that holds a wildcard and more, such as {id}:cancel, or empty.
// A segment that opens a wildcard and does not close it is left to the multiplexer, which names the fault.
func partWildcard(routePath string) string {
	for _, segment := range strings.Split(routePath, "/") {
		open := strings.Index(segment, "{")
		if open < 0 || !strings.Contains(segment, "}") {
			continue
		}
		if open != 0 || !strings.HasSuffix(segment, "}") || strings.Count(segment, "{") != 1 {
			return segment
		}
	}
	return ""
}

// ownPath is the path under the base path that the generated service keeps for its own routes, such as the tenant
// provisioning (ST-SUP-RC27-OC09).
const ownPath = "/stego"

// underOwnPath reports whether a declared path after the base path is under ownPath.
func underOwnPath(routePath string) bool {
	return routePath == ownPath || strings.HasPrefix(routePath, ownPath+"/")
}

// validateOwnRoutes refuses each declared route under <base path>/stego/, which the generated service keeps for its
// own routes, such as Provision and Retire: the route of a command or a query, and the path_prefix of a collection,
// which the REST API serves its routes under (ST-SUP-RC27-OC09, ST-SUP-RC27-OC11). A route there would match a
// request of the tenant provisioning, or one near it, with a handler that the tenant check does not expect.
func validateOwnRoutes(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	message := func(what, found string) string {
		return fmt.Sprintf("%s %q is under %s/, which the generated service keeps for its own routes, such as the tenant provisioning; give it another path", what, found, ownPath)
	}
	for i, command := range service.Commands {
		if _, routePath, _ := strings.Cut(command.Route, " "); underOwnPath(routePath) {
			faults = append(faults, ValidationError{Category: "command", Rule: "own-route", Path: commandPath(i) + ".route", Found: command.Route,
				Message: message(fmt.Sprintf("the route of command %q,", command.Name), command.Route)})
		}
	}
	for i, query := range service.Queries {
		if _, routePath, _ := strings.Cut(query.Route, " "); underOwnPath(routePath) {
			faults = append(faults, ValidationError{Category: "query", Rule: "own-route", Path: queryPath(i) + ".route", Found: query.Route,
				Message: message(fmt.Sprintf("the route of query %q,", query.Name), query.Route)})
		}
	}
	for _, collection := range service.Collections {
		if underOwnPath(collection.PathPrefix) {
			faults = append(faults, ValidationError{Category: "collection", Rule: "own-route", Path: "collections." + collection.Name + ".path_prefix",
				Found: collection.PathPrefix, Message: message(fmt.Sprintf("the path_prefix of collection %q,", collection.Name), collection.PathPrefix)})
		}
	}
	return faults
}

// OperationPattern gives the pattern that serves a command or query route under the service's base path, as the
// HTTP multiplexer reads it.
func OperationPattern(basePath, route string) string {
	verb, routePath, _ := strings.Cut(route, " ")
	return verb + " " + strings.TrimSuffix(basePath, "/") + routePath
}

// registerRoute registers a pattern on mux, and gives the multiplexer's refusal of a pattern that is not valid or
// conflicts with one that it holds as an error.
func registerRoute(mux *http.ServeMux, pattern string) (err error) {
	defer func() {
		if failure := recover(); failure != nil {
			err = fmt.Errorf("%v", failure)
		}
	}()
	mux.HandleFunc(pattern, func(http.ResponseWriter, *http.Request) {})
	return nil
}

var (
	refusalName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	refusalCode = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,62}$`)
	// reservedCodes are the codes that the handler keeps for an unexpected error and for a conflict.
	reservedCodes    = map[string]bool{"internal": true, "conflict": true}
	refusalStatuses  = []int{400, 403, 404, 409, 412, 422}
	refusalStatusSet = map[int]bool{400: true, 403: true, 404: true, 409: true, 412: true, 422: true}
)

// validateOperationRefusals checks the refusals of each command and query (ST-DECL-INV56): a name in lower snake
// case and a well-formed code, each unique in its command or query, a code that is not reserved, and a known status.
func validateOperationRefusals(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	for i, command := range service.Commands {
		faults = append(faults, refusalFaults("command", command.Name, commandPath(i), command.Refusals)...)
	}
	for i, query := range service.Queries {
		faults = append(faults, refusalFaults("query", query.Name, queryPath(i), query.Refusals)...)
	}
	return faults
}

func refusalFaults(kind, name, path string, refusals []types.Refusal) []ValidationError {
	var faults []ValidationError
	names, codes := map[string]bool{}, map[string]bool{}
	statuses := make([]string, len(refusalStatuses))
	for i, status := range refusalStatuses {
		statuses[i] = strconv.Itoa(status)
	}
	for i, refusal := range refusals {
		at := fmt.Sprintf("%s.refusals[%d]", path, i)
		fault := func(field, found, message string, allowed ...string) {
			faults = append(faults, ValidationError{Category: kind, Rule: "operation-refusal", Path: at + "." + field, Found: found, Allowed: allowed, Message: fmt.Sprintf("%s %q has the refusal %q: %s", kind, name, refusal.Name, message)})
		}
		switch {
		case !refusalName.MatchString(refusal.Name):
			fault("name", refusal.Name, "its name must be in lower snake case")
		case names[refusal.Name]:
			fault("name", refusal.Name, "its name is used twice; give each refusal its own name")
		}
		names[refusal.Name] = true
		switch {
		case reservedCodes[refusal.Code]:
			fault("code", refusal.Code, fmt.Sprintf("the code %q is reserved for the handler; choose another code", refusal.Code))
		case !refusalCode.MatchString(refusal.Code):
			fault("code", refusal.Code, fmt.Sprintf("the code %q must match %s", refusal.Code, refusalCode))
		case codes[refusal.Code]:
			fault("code", refusal.Code, fmt.Sprintf("the code %q is used twice; give each refusal its own code", refusal.Code))
		}
		codes[refusal.Code] = true
		if !refusalStatusSet[refusal.Status] {
			fault("status", strconv.Itoa(refusal.Status), fmt.Sprintf("the status %d is not one a refusal may answer with", refusal.Status), statuses...)
		}
	}
	return faults
}

// validateCommandRetry checks that each command's Retry on conflict is a whole number from 0 to 3 and its Lock
// timeout a duration from 100 ms to 10 s (ST-DECL-INV80).
func validateCommandRetry(commands []types.Command) []ValidationError {
	var faults []ValidationError
	for i, command := range commands {
		if command.RetryOnConflict != "" {
			if retries, err := strconv.Atoi(command.RetryOnConflict); err != nil || retries < 0 || retries > 3 {
				faults = append(faults, ValidationError{Category: "command", Rule: "command-retry", Path: commandPath(i) + ".retry_on_conflict", Found: command.RetryOnConflict, Allowed: []string{"0", "1", "2", "3"}, Message: fmt.Sprintf("command %q has the retry on conflict %q; it must be a whole number from 0 to 3", command.Name, command.RetryOnConflict)})
			}
		}
		if command.LockTimeout != "" {
			if timeout, err := time.ParseDuration(command.LockTimeout); err != nil || timeout < 100*time.Millisecond || timeout > 10*time.Second {
				faults = append(faults, ValidationError{Category: "command", Rule: "command-lock-timeout", Path: commandPath(i) + ".lock_timeout", Found: command.LockTimeout, Message: fmt.Sprintf("command %q has the lock timeout %q; it must be a duration from 100ms to 10s", command.Name, command.LockTimeout)})
			}
		}
	}
	return faults
}

// The defaults of a command's Retry on conflict and Lock timeout (ST-DECL-EN18).
const (
	defaultRetryOnConflict = 0
	defaultLockTimeout     = "2s"
)

// commandSettings resolves the Retry on conflict of each command, 0 when it is omitted, and its Lock timeout, 2s
// when it is omitted, at the paths that the faults use.
func commandSettings(service *types.ServiceDeclaration) []Setting {
	var settings []Setting
	for i, command := range service.Commands {
		retry := Setting{Path: commandPath(i) + ".retry_on_conflict", Value: defaultRetryOnConflict, Default: true}
		if command.RetryOnConflict != "" {
			retry = Setting{Path: retry.Path, Value: command.RetryOnConflict}
			if n, err := strconv.Atoi(command.RetryOnConflict); err == nil {
				retry.Value = n
			}
		}
		settings = append(settings, retry, resolved(commandPath(i)+".lock_timeout", command.LockTimeout, defaultLockTimeout))
	}
	return settings
}
