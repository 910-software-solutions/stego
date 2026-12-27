package compiler

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	pathpkg "path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
)

// BaseAPIRule is the rule that a fault names when the head takes something out of the API of the base, or changes it
// so that a client of the base stops working (ST-GEN-INV46).
const BaseAPIRule = "ST-GEN-INV46"

// MaxAPIFileBytes is the most bytes that the check reads of one OpenAPI document or proto file.
const MaxAPIFileBytes = 16 << 20

// openAPIName is the file name of an OpenAPI document that a component writes.
const openAPIName = "openapi.json"

// ServiceAPI is what one version of a service shows its clients: its OpenAPI documents, by their path in the
// output folder, and its gRPC methods.
type ServiceAPI struct {
	Documents map[string][]byte
	Methods   []RPCMethod
	// Breaks are the api_breaks of its declaration, and collections the entity of each collection by its name.
	Breaks      []types.APIBreak
	collections map[string]string
	// basePath and earlier are the base path of its current major version, and the earlier versions that it serves.
	basePath string
	earlier  []types.EarlierVersion
}

// newServiceAPI gives the API of a declaration with the documents.
func newServiceAPI(service *types.ServiceDeclaration, documents map[string][]byte, methods []RPCMethod) *ServiceAPI {
	api := &ServiceAPI{Documents: documents, Methods: methods, Breaks: service.APIBreaks, collections: map[string]string{},
		basePath: service.BasePath, earlier: service.EarlierVersions}
	for _, collection := range service.Collections {
		api.collections[collection.Name] = collection.Entity
	}
	return api
}

// APIDocuments gives each OpenAPI document among the generated files of a run, by its path in the output folder.
func APIDocuments(files []gen.File) map[string][]byte {
	documents := map[string][]byte{}
	for _, file := range files {
		if IsAPIDocument(file.Path) {
			documents[file.Path] = file.Bytes()
		}
	}
	return documents
}

// IsAPIDocument tells whether a generated file is an OpenAPI document of the service.
func IsAPIDocument(name string) bool {
	return pathpkg.Base(name) == openAPIName || earlierDocument.MatchString(pathpkg.Base(name))
}

// earlierDocument is the file name of the OpenAPI document of an earlier major version (gen.EarlierDocument).
var earlierDocument = regexp.MustCompile(`^openapi\.v[1-9][0-9]*\.json$`)

// ReadBaseAPI reads the API of the release at the base ref (ST-GEN-INV46): each OpenAPI document that its record
// lists, and the gRPC methods that its declaration serves. read gives a file of the base commit by its path in the
// service folder, and tells whether the commit holds it. A file whose bytes are not those that the record names is a
// fault of BaseRecordRule, as an API that was changed by hand is not the one that runs. With no release at the base
// there is no API, and with a fault there is none to compare.
func ReadBaseAPI(base BaseSource, read func(name string, limit int64) ([]byte, bool, error)) (*ServiceAPI, []BaseFault, error) {
	applied, declared, err := baseRelease(base)
	if err != nil || applied == nil {
		return nil, nil, err
	}
	out := "out"
	if applied.Inputs != nil && applied.Inputs.Options.OutputDir != "" {
		out = applied.Inputs.Options.OutputDir
	}
	var faults []BaseFault
	held := func(name, digest string) ([]byte, error) {
		data, found, err := read(name, MaxAPIFileBytes)
		if err != nil {
			return nil, fmt.Errorf("read %s at the base ref %s (commit %s): %w", name, base.Ref, base.Commit, err)
		}
		if found && HashBytes(data) == digest {
			return data, nil
		}
		what := "has other bytes than the record there names"
		if !found {
			what = "is not in the commit, and the record there names it"
		}
		faults = append(faults, BaseFault{Rule: BaseRecordRule, Message: fmt.Sprintf(
			"the file %s, which holds the API of the base ref %s (commit %s), %s, so the API that runs is not known. Run stego apply on the base and commit what it writes", name, base.Ref, base.Commit, what)})
		return nil, nil
	}
	documents := map[string][]byte{}
	for _, name := range slices.Sorted(maps.Keys(applied.Files)) {
		if !IsAPIDocument(name) {
			continue
		}
		data, err := held(pathpkg.Join(out, name), applied.Files[name])
		if err != nil {
			return nil, nil, err
		}
		documents[name] = data
	}
	methods, err := serviceMethods(declared, func(name string) ([]byte, error) {
		digest := ""
		if applied.Inputs != nil {
			digest = applied.Inputs.Files[name].SHA256
		}
		return held(name, digest)
	})
	if len(faults) > 0 {
		return nil, faults, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("the gRPC methods at the base ref %s (commit %s): %w", base.Ref, base.Commit, err)
	}
	return newServiceAPI(declared, documents, methods), nil, nil
}

// HeadAPI gives the API of the head: the OpenAPI documents that its generation wrote, and the gRPC methods that its
// declaration serves, whose proto files are read from the project folder.
func HeadAPI(projectDir string, head *types.ServiceDeclaration, documents map[string][]byte) (*ServiceAPI, error) {
	methods, err := serviceMethods(head, func(name string) ([]byte, error) {
		return readProjectFile(projectDir, name, MaxAPIFileBytes)
	})
	if err != nil {
		return nil, fmt.Errorf("the gRPC methods of the head: %w", err)
	}
	return newServiceAPI(head, documents, methods), nil
}

// APIFaults holds the API of the head against the API of the base (ST-GEN-INV46). A client that was written for the
// base must work with the head: each operation, parameter and member that the base has is there, with the same type;
// the head asks for nothing more in a request, refuses no value that the base took, and gives in an answer each member
// that the base always gave. What the head adds is no fault. The rules are those of AIP-180. The check reads what a
// client depends on, not the bytes of the documents, so a new text of a description is no fault.
//
// An entry of the api_breaks of the head lets the change of the one field, operation or parameter that it names pass, and it is
// given back as a note with its reason. It counts once: an entry that the base holds already lets nothing pass, and one
// that names no change is a fault, so no entry can cover a change that nobody meant.
//
// An earlier version of the API that the head no longer serves passes from the day after its last day, and today is
// the day of the check; before it, the version is one fault (versionFaults).
func APIFaults(base, head *ServiceAPI, today time.Time) (faults []BaseFault, notes []string, err error) {
	if base == nil {
		return nil, nil, nil
	}
	found := &apiChanges{changes: map[apiChange][]string{}}
	faults, gone := versionFaults(base, head, today)
	if err := compareDocuments(found, base, head, gone); err != nil {
		return nil, nil, err
	}
	compareMethods(found, base.Methods, head.Methods, gone)
	for _, entry := range head.Breaks {
		if slices.Contains(base.Breaks, entry) {
			continue
		}
		if !found.accept(entry) {
			faults = append(faults, BaseFault{Rule: BaseAPIRule, Message: fmt.Sprintf("the entry of api_breaks for %s names no change of the API in this release; take it out", entry.Subject())})
			continue
		}
		if entry.Parameter != "" {
			notes = append(notes, fmt.Sprintf("api_breaks changes %s of the API at once, and an app that does not follow stops working. Reason: %s", entry.Subject(), entry.Reason))
			continue
		}
		notes = append(notes, fmt.Sprintf("api_breaks takes %s out of the API at once, and an app that uses it stops working. Reason: %s", entry.Subject(), entry.Reason))
	}
	return append(faults, found.faults()...), notes, nil
}

// apiRemedy ends the text of each fault of BaseAPIRule.
const apiRemedy = "An app that uses it stops working. Keep it in this major version of the API, and take it out in the next one, which the same binary serves beside this one (last_version, earlier_versions)"

// parameterRemedy follows apiRemedy for a change of a parameter, and gives the entry that lets it pass. A header that each
// request must have, such as Stego-Tenant, is on every operation, so no entry of one field or one operation covers it.
const parameterRemedy = ". When each app follows with this release, let it pass once with this entry in service.yaml: api_breaks: [{parameter: %q, reason: \"<why the change cannot wait>\"}]"

// apiChange is one change that breaks a client: the field that it is about, when it is about one, the name of the
// parameter that is new, gone or required now, when it is about one, and its text.
type apiChange struct {
	field     apiField
	parameter string
	text      string
}

// apiField is a field of an entity, or of a protobuf message by its full name.
type apiField struct{ entity, name string }

// apiChanges collects each change that breaks a client, with the operations that it is in, so that one change of an
// entity is one fault and not one for each operation.
type apiChanges struct {
	changes map[apiChange][]string
}

// add notes that the operation has the change.
func (c *apiChanges) add(operation string, field apiField, text string) {
	c.note(operation, apiChange{field: field, text: text})
}

func (c *apiChanges) note(operation string, change apiChange) {
	if !slices.Contains(c.changes[change], operation) {
		c.changes[change] = append(c.changes[change], operation)
	}
}

// accept takes out each change that the entry names, and tells whether there was one.
func (c *apiChanges) accept(entry types.APIBreak) bool {
	accepted := false
	for change, operations := range c.changes {
		if entry.Field != "" {
			if change.field.entity+"."+change.field.name == entry.Field {
				delete(c.changes, change)
				accepted = true
			}
			continue
		}
		if entry.Parameter != "" {
			if change.parameter == entry.Parameter {
				delete(c.changes, change)
				accepted = true
			}
			continue
		}
		if at := slices.Index(operations, entry.Operation); at >= 0 {
			accepted = true
			if operations = slices.Delete(operations, at, at+1); len(operations) == 0 {
				delete(c.changes, change)
				continue
			}
			c.changes[change] = operations
		}
	}
	return accepted
}

// apiNamedOperations is how many operations the text of a fault names; it gives the number of the others.
const apiNamedOperations = 5

// faults gives one fault for each change, in the order of their texts.
func (c *apiChanges) faults() []BaseFault {
	var faults []BaseFault
	order := slices.SortedFunc(maps.Keys(c.changes), func(a, b apiChange) int {
		return cmp.Or(strings.Compare(a.text, b.text), strings.Compare(a.field.entity, b.field.entity), strings.Compare(a.field.name, b.field.name))
	})
	for _, change := range order {
		operations := slices.Clone(c.changes[change])
		slices.Sort(operations)
		where := strings.Join(operations[:min(len(operations), apiNamedOperations)], ", ")
		if more := len(operations) - apiNamedOperations; more > 0 {
			where += fmt.Sprintf(" and %d more", more)
		}
		remedy := apiRemedy
		if change.parameter != "" {
			remedy += fmt.Sprintf(parameterRemedy, change.parameter)
		}
		faults = append(faults, BaseFault{Rule: BaseAPIRule, Entity: change.field.entity, Field: change.field.name, Message: fmt.Sprintf("%s: %s. %s", change.text, where, remedy)})
	}
	return faults
}

// apiDocument is one decoded OpenAPI document.
type apiDocument struct {
	name string
	root map[string]any
}

// apiOperation is one operation of a document, with the names of the parameters of its path in their order.
type apiOperation struct {
	document   apiDocument
	title      string
	operation  map[string]any
	shared     []any
	pathParams []string
}

// pathParameter is a parameter in a path of an OpenAPI document. Its name is no part of the address.
var pathParameter = regexp.MustCompile(`\{([^{}]*)\}`)

// apiMethods are the keys of a path item of OpenAPI 3.0 that hold an operation.
var apiMethods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// documentOperations gives the operations of the documents, by the document, the method and the path with no names of
// path parameters.
func documentOperations(documents map[string][]byte) (map[string][]apiOperation, error) {
	operations := map[string][]apiOperation{}
	for _, name := range slices.Sorted(maps.Keys(documents)) {
		decoder := json.NewDecoder(bytes.NewReader(documents[name]))
		decoder.UseNumber()
		document := apiDocument{name: name}
		if err := decoder.Decode(&document.root); err != nil {
			return nil, fmt.Errorf("the OpenAPI document %s: %w", name, err)
		}
		if _, err := decoder.Token(); err != io.EOF {
			return nil, fmt.Errorf("the OpenAPI document %s holds more than one JSON value", name)
		}
		paths := jsonObject(document.root["paths"])
		for _, path := range slices.Sorted(maps.Keys(paths)) {
			item := jsonObject(document.resolve(paths[path]))
			var names []string
			for _, match := range pathParameter.FindAllStringSubmatch(path, -1) {
				names = append(names, match[1])
			}
			for _, method := range apiMethods {
				operation, there := item[method].(map[string]any)
				if !there {
					continue
				}
				key := strings.ToUpper(method) + " " + pathParameter.ReplaceAllString(path, "{}")
				operations[key] = append(operations[key], apiOperation{document: document, title: strings.ToUpper(method) + " " + path,
					operation: operation, shared: jsonList(item["parameters"]), pathParams: names})
			}
		}
	}
	return operations, nil
}

// compareDocuments holds each operation of the documents of the base against the same operation of the head. gone are
// the versions that the head no longer serves, which versionFaults judges as a whole.
func compareDocuments(found *apiChanges, base, head *ServiceAPI, gone []int) error {
	before, err := documentOperations(base.Documents)
	if err != nil {
		return fmt.Errorf("the base: %w", err)
	}
	after, err := documentOperations(head.Documents)
	if err != nil {
		return fmt.Errorf("the head: %w", err)
	}
	for _, key := range slices.Sorted(maps.Keys(before)) {
		for _, old := range before[key] {
			if len(after[key]) == 0 {
				_, path, _ := strings.Cut(old.title, " ")
				if slices.ContainsFunc(gone, func(version int) bool { return strings.HasPrefix(path, types.VersionBase(base.basePath, version)+"/") }) {
					continue
				}
				found.add(old.title, apiField{}, "the API no longer serves an operation")
				continue
			}
			// Two documents can hold one operation, such as the status of a revocation. Each is served by one handler,
			// so the operation of the document of the same name is taken, else the first.
			now := after[key][0]
			for _, candidate := range after[key] {
				if candidate.document.name == old.document.name {
					now = candidate
				}
			}
			c := &apiComparison{found: found, title: old.title, base: old.document, head: now.document, seen: map[string]bool{}}
			for _, tag := range jsonList(old.operation["tags"]) {
				c.entity = cmp.Or(c.entity, base.collections[jsonText(tag)])
			}
			if err := c.operation(old, now); err != nil {
				return fmt.Errorf("%s: %w", old.title, err)
			}
		}
	}
	return nil
}

// apiComparison compares one operation of the base with the same operation of the head.
type apiComparison struct {
	found      *apiChanges
	title      string
	base, head apiDocument
	// entity is the entity of the collection of the operation, and field the field whose value is compared now.
	entity string
	field  apiField
	// seen holds each pair of named schemas that is compared already in this operation, by their references and the
	// direction, so a schema that names itself ends.
	seen map[string]bool
}

// change notes a change that breaks a client of the operation.
func (c *apiComparison) change(format string, args ...any) {
	c.found.add(c.title, c.field, fmt.Sprintf(format, args...))
}

// parameter notes that the parameter is new, gone or required now, in a way that breaks a client of the operation.
func (c *apiComparison) parameter(name, format string) {
	c.found.note(c.title, apiChange{field: c.field, parameter: name, text: fmt.Sprintf(format, name)})
}

// direction is the way that a value goes: a request holds what the client sends, and an answer what it reads.
type direction string

const (
	inRequest direction = "request"
	inAnswer  direction = "answer"
)

// operationKeys are the keys of an operation that the check compares itself or that no client depends on.
var operationKeys = []string{"operationId", "parameters", "requestBody", "responses", "summary", "description", "tags", "deprecated", "externalDocs", oldAddressKey}

func (c *apiComparison) operation(old, now apiOperation) error {
	// The generated clients and the CLI name their method from the operation ID.
	if before, after := jsonText(old.operation["operationId"]), jsonText(now.operation["operationId"]); before != "" && before != after {
		c.change("the operation ID %s, from which a generated client names its method, is now %q", before, after)
	}
	c.otherKeys("the operation", old.operation, now.operation, operationKeys)
	c.parameters(old, now)
	before, after := jsonObject(c.base.resolve(old.operation["requestBody"])), jsonObject(c.head.resolve(now.operation["requestBody"]))
	if after["required"] == true && before["required"] != true {
		c.change("a request must now have a body")
	}
	if before != nil {
		if after == nil {
			c.change("the operation no longer takes a body")
		} else {
			c.content(inRequest, "the request body", before["content"], after["content"])
		}
	}
	return c.responses(jsonObject(old.operation["responses"]), jsonObject(now.operation["responses"]))
}

// parameters compares the parameters of the two operations: by their place for a path parameter, whose name is no part
// of a request, and by place and name for each other one.
func (c *apiComparison) parameters(old, now apiOperation) {
	before, after := c.base.parameters(old), c.head.parameters(now)
	for _, key := range slices.Sorted(maps.Keys(before)) {
		name := "the parameter " + jsonText(before[key]["name"])
		parameter, there := after[key]
		if !there {
			c.parameter(jsonText(before[key]["name"]), "the parameter %s is gone")
			continue
		}
		if parameter["required"] == true && before[key]["required"] != true {
			c.parameter(jsonText(before[key]["name"]), "the parameter %s is now required")
		}
		// The names of the fields that a list takes in fields, orderBy and search.
		for _, set := range []string{fieldNamesKey, prefixNamesKey} {
			if names, given := before[key][set]; given {
				for _, field := range missing(jsonList(names), jsonList(parameter[set])) {
					c.change("%s no longer takes the field %v", name, field)
				}
			}
		}
		c.otherKeys(name, before[key], parameter, []string{"name", "in", "required", "schema", "description", "deprecated", "example", "examples", fieldNamesKey, prefixNamesKey})
		c.schema(inRequest, name, before[key]["schema"], parameter["schema"])
	}
	for _, key := range slices.Sorted(maps.Keys(after)) {
		if _, there := before[key]; !there && after[key]["required"] == true {
			c.parameter(jsonText(after[key]["name"]), "the new parameter %s is required")
		}
	}
}

// fieldNamesKey and prefixNamesKey are the OpenAPI extensions of a list parameter that name the fields it takes, and
// the fields that search matches by the start of their text.
const (
	fieldNamesKey  = "x-stego-fields"
	prefixNamesKey = "x-stego-prefix-fields"
	// oldNameKey is on an old name of a member and gives the present one, which holds the same value; otherDefaultKey
	// gives the default of a member with two names (ST-SUP-RC20-OC73).
	oldNameKey      = "x-stego-old-name-of"
	otherDefaultKey = "x-stego-default"
	// oldAddressKey marks an operation, or a value, of an old address of a renamed entity. An old address that goes
	// is an operation that goes.
	oldAddressKey = "x-stego-old-address"
)

// parameters gives the parameters of an operation with those of its path item, by their place and name.
func (d apiDocument) parameters(op apiOperation) map[string]map[string]any {
	parameters := map[string]map[string]any{}
	for _, value := range append(slices.Clone(op.shared), jsonList(op.operation["parameters"])...) {
		parameter := jsonObject(d.resolve(value))
		in, name := jsonText(parameter["in"]), jsonText(parameter["name"])
		switch in {
		case "path":
			name = fmt.Sprintf("%03d", slices.Index(op.pathParams, name))
		case "header":
			name = strings.ToLower(name)
		}
		parameters[in+" "+name] = parameter
	}
	return parameters
}

// responses compares the answers of the operation. An answer of success that goes is a fault; an error that the head
// no longer gives is none.
func (c *apiComparison) responses(before, after map[string]any) error {
	for _, status := range slices.Sorted(maps.Keys(before)) {
		old := jsonObject(c.base.resolve(before[status]))
		value, there := after[status]
		if !there {
			if !strings.HasPrefix(status, "4") && !strings.HasPrefix(status, "5") {
				c.change("the answer %s is gone", status)
			}
			continue
		}
		now := jsonObject(c.head.resolve(value))
		what := "the answer " + status
		headers := map[string]any{}
		for name, header := range jsonObject(now["headers"]) {
			headers[strings.ToLower(name)] = header
		}
		oldHeaders := jsonObject(old["headers"])
		for _, name := range slices.Sorted(maps.Keys(oldHeaders)) {
			header, there := headers[strings.ToLower(name)]
			if !there {
				c.change("%s no longer has the header %s", what, name)
				continue
			}
			c.schema(inAnswer, "the header "+name+" of "+what, jsonObject(c.base.resolve(oldHeaders[name]))["schema"], jsonObject(c.head.resolve(header))["schema"])
		}
		if old["content"] != nil {
			c.content(inAnswer, what, old["content"], now["content"])
		}
	}
	return nil
}

// content compares the media types of a body.
func (c *apiComparison) content(way direction, what string, before, after any) {
	given := jsonObject(after)
	for _, media := range slices.Sorted(maps.Keys(jsonObject(before))) {
		now, there := given[media]
		if !there {
			c.change("%s no longer has the media type %s", what, media)
			continue
		}
		c.schema(way, what, jsonObject(jsonObject(before)[media])["schema"], jsonObject(now)["schema"])
	}
}

// annotationKeys are the keys of a schema that no client depends on, and shapeKeys those that schema compares.
var (
	annotationKeys = []string{"title", "description", "example", "examples", "externalDocs", "deprecated", "xml", "x-sensitive", "x-stego-opaque", oldAddressKey}
	shapeKeys      = []string{"type", "format", "properties", "required", "items", "additionalProperties", "allOf", "anyOf", "enum", "nullable",
		"minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties", "minimum", "maximum", "pattern", "default", "readOnly", "writeOnly", "x-kept", "x-output-only", oldNameKey, otherDefaultKey}
)

// apiSchema is a schema with its references followed and its allOf parts put together.
type apiSchema struct {
	// name is the name of the schema among the components of its document, or empty.
	name string
	keys map[string]any
	// members are the properties, each with the name of the schema that declares it.
	members  map[string]apiMember
	required []string
	// choices are the parts of an anyOf that each only names required members: a body must meet one of them.
	choices [][]string
}

// present gives the present name of a member: itself, or the name that it is an old name of.
func (s apiSchema) present(member string) string {
	if name := jsonText(jsonObject(s.members[member].value)[oldNameKey]); name != "" {
		return name
	}
	return member
}

// names gives a member and each old name of it.
func (s apiSchema) names(member string) []string {
	names := []string{member}
	for name := range s.members {
		if name != member && s.present(name) == member {
			names = append(names, name)
		}
	}
	return names
}

type apiMember struct {
	owner string
	value any
}

// flat gives a schema of the document in the form that the check compares.
func (d apiDocument) flat(value any) apiSchema {
	out := apiSchema{keys: map[string]any{}, members: map[string]apiMember{}}
	d.flatten(value, &out, 0)
	slices.Sort(out.required)
	out.required = slices.Compact(out.required)
	return out
}

// maxSchemaParts bounds how deep the parts of an allOf are followed.
const maxSchemaParts = 16

func (d apiDocument) flatten(value any, out *apiSchema, depth int) {
	name := ""
	if reference := jsonText(jsonObject(value)["$ref"]); reference != "" {
		name = pathpkg.Base(reference)
		value = d.resolve(value)
	}
	if depth == 0 {
		out.name = name
	}
	for key, part := range jsonObject(value) {
		switch key {
		case "properties":
			for member, schema := range jsonObject(part) {
				out.members[member] = apiMember{owner: name, value: schema}
			}
		case "required":
			for _, member := range jsonList(part) {
				out.required = append(out.required, jsonText(member))
			}
		case "allOf":
			if depth >= maxSchemaParts {
				out.keys[key] = part
				continue
			}
			for _, schema := range jsonList(part) {
				d.flatten(schema, out, depth+1)
			}
		case "anyOf":
			choices, only := requiredChoices(part)
			if !only {
				out.keys[key] = part
				continue
			}
			out.choices = append(out.choices, choices...)
		default:
			out.keys[key] = part
		}
	}
}

// requiredChoices reads an anyOf whose parts only name required members, and tells whether it is one.
func requiredChoices(value any) ([][]string, bool) {
	var choices [][]string
	for _, part := range jsonList(value) {
		schema := jsonObject(part)
		if len(schema) != 1 || schema["required"] == nil {
			return nil, false
		}
		var members []string
		for _, member := range jsonList(schema["required"]) {
			members = append(members, jsonText(member))
		}
		choices = append(choices, members)
	}
	return choices, len(choices) > 0
}

// schema compares two schemas of one value that goes the given way. what names the value in the text of a fault.
func (c *apiComparison) schema(way direction, what string, before, after any) {
	oldRef, newRef := jsonText(jsonObject(before)["$ref"]), jsonText(jsonObject(after)["$ref"])
	if oldRef != "" && newRef != "" {
		pair := string(way) + " " + oldRef + " " + newRef
		if c.seen[pair] {
			return
		}
		c.seen[pair] = true
	}
	old, now := c.base.flat(before), c.head.flat(after)
	if was, is := typeName(old.keys), typeName(now.keys); was != is {
		c.change("the type of %s changed from %s to %s", what, was, is)
		return
	}
	c.values(way, what, old.keys, now.keys)
	c.members(way, what, old, now)
	if old.keys["items"] != nil {
		c.schema(way, "an item of "+what, old.keys["items"], now.keys["items"])
	}
	c.additional(way, what, old.keys["additionalProperties"], now.keys["additionalProperties"])
	// A key that this check does not know can narrow a value, so a change of it is refused.
	c.otherKeys(what, without(old.keys, "anyOf"), without(now.keys, "anyOf"), append(slices.Clone(annotationKeys), shapeKeys...))
	if !reflect.DeepEqual(old.keys["anyOf"], now.keys["anyOf"]) {
		c.change("the choices (anyOf) of %s changed", what)
	}
}

// int32 bounds, as an open retype holds them on a field that it widens (gen.HeldBounds, ST-DECL-Q48).
const (
	leastInt32 = -1 << 31
	mostInt32  = 1<<31 - 1
)

// typeName gives the type of a schema as a client sees it. The format password is a mark for a screen and no type. An
// int64 whose bounds are those of an int32 is an int32 to a client: a retype that widens the field holds these bounds
// until its contract step, and the client meets the wider values only then.
func typeName(keys map[string]any) string {
	kind, format := jsonText(keys["type"]), jsonText(keys["format"])
	if kind == "" {
		return "any value"
	}
	if format == "int64" && kind == "integer" {
		least, bounded := jsonNumber(keys["minimum"])
		most, limited := jsonNumber(keys["maximum"])
		if bounded && limited && least >= leastInt32 && most <= mostInt32 {
			format = "int32"
		}
	}
	if format == "" || format == "password" {
		return kind
	}
	return kind + " (" + format + ")"
}

// limit gives the limit of the key of a schema. The format int32 is a limit of its own.
func limit(keys map[string]any, key string) (float64, bool) {
	given, there := jsonNumber(keys[key])
	if jsonText(keys["format"]) != "int32" {
		return given, there
	}
	switch key {
	case "minimum":
		if !there || given < leastInt32 {
			return leastInt32, true
		}
	case "maximum":
		if !there || given > mostInt32 {
			return mostInt32, true
		}
	}
	return given, there
}

// values compares what the two schemas allow for one value.
func (c *apiComparison) values(way direction, what string, before, after map[string]any) {
	if way == inAnswer {
		// More values in an answer are no fault: a client must expect a new value of an enum (AIP-180) and a longer text.
		if after["nullable"] == true && before["nullable"] != true {
			c.change("%s can now be null", what)
		}
		return
	}
	if before["nullable"] == true && after["nullable"] != true {
		c.change("%s can no longer be null", what)
	}
	if values := after["enum"]; values != nil {
		if before["enum"] == nil {
			c.change("%s now takes only some values", what)
		}
		for _, value := range missing(jsonList(before["enum"]), jsonList(values)) {
			c.change("%s no longer takes the value %v", what, value)
		}
	}
	for _, bound := range []struct {
		key  string
		most bool
	}{{"minLength", false}, {"maxLength", true}, {"minItems", false}, {"maxItems", true}, {"minProperties", false}, {"maxProperties", true}, {"minimum", false}, {"maximum", true}} {
		now, bounded := limit(after, bound.key)
		if !bounded {
			continue
		}
		was, had := limit(before, bound.key)
		if !had && bound.key != "minimum" && !bound.most {
			was, had = 0, true
		}
		if !had || (bound.most && now < was) || (!bound.most && now > was) {
			c.change("the limit %s of %s is now narrower: %s", bound.key, what, jsonPrinted(after[bound.key]))
		}
	}
	if pattern := after["pattern"]; pattern != nil && pattern != before["pattern"] {
		c.change("%s must now match another pattern", what)
	}
	was, is := cmp.Or(before["default"], before[otherDefaultKey]), cmp.Or(after["default"], after[otherDefaultKey])
	if was != nil && !reflect.DeepEqual(was, is) {
		c.change("the default of %s changed from %s to %s", what, jsonPrinted(was), jsonPrinted(is))
	}
	for key, meaning := range map[string]string{"x-kept": "can no longer be changed", "x-output-only": "is no longer set by a client"} {
		if after[key] == true && before[key] != true {
			c.change("%s %s", what, meaning)
		}
	}
}

// members compares the members of an object.
func (c *apiComparison) members(way direction, what string, old, now apiSchema) {
	// A member marked readOnly is in no request, and one marked writeOnly in no answer.
	hidden := "readOnly"
	if way == inAnswer {
		hidden = "writeOnly"
	}
	shown := func(document apiDocument, members map[string]apiMember, name string) bool {
		member, there := members[name]
		return there && document.flat(member.value).keys[hidden] != true
	}
	name := func(member string) string {
		owner := old.members[member].owner
		if owner == "" {
			owner = old.name
		}
		if owner == "" {
			return fmt.Sprintf("the member %s of %s", member, what)
		}
		return "the member " + owner + "." + member
	}
	// about sets the field that a change is about: a member of the schema of an entity is its field, and a member
	// inside the value of a field belongs to that field.
	outer := c.field
	defer func() { c.field = outer }()
	about := func(member string, schema apiSchema) {
		if outer != (apiField{}) {
			return
		}
		c.field = apiField{}
		if entity := c.entityOf(cmp.Or(schema.members[member].owner, schema.name)); entity != "" {
			c.field = apiField{entity, member}
		}
	}
	for _, member := range slices.Sorted(maps.Keys(old.members)) {
		if !shown(c.base, old.members, member) {
			continue
		}
		about(member, old)
		if !shown(c.head, now.members, member) {
			if way == inRequest {
				c.change("a request no longer takes %s", name(member))
			} else {
				c.change("an answer no longer gives %s", name(member))
			}
			continue
		}
		c.schema(way, name(member), old.members[member].value, now.members[member].value)
		// Two names of one value stay two names of one value, and a member does not become a name of another one.
		for _, other := range []string{old.present(member), now.present(member)} {
			if shown(c.base, old.members, other) && shown(c.head, now.members, other) && (old.present(member) == old.present(other)) != (now.present(member) == now.present(other)) {
				c.change("%s and %s no longer hold what they held: one of the two is now, or was, only another name of the other", name(member), name(other))
				break
			}
		}
	}
	if way == inAnswer {
		for _, member := range old.required {
			if shown(c.base, old.members, member) && shown(c.head, now.members, member) && !slices.Contains(now.required, now.present(member)) && !slices.Contains(now.required, member) {
				about(member, old)
				c.change("an answer no longer always gives %s", name(member))
			}
		}
		return
	}
	for _, member := range now.required {
		// A request gives a value under one of its names, so a name that the base required meets the new one.
		names := now.names(member)
		given := slices.ContainsFunc(old.required, func(was string) bool { return len(missing(old.names(was), names)) == 0 })
		if !given && shown(c.head, now.members, member) {
			about(member, now)
			if _, there := old.members[member]; there {
				c.change("a request must now give %s", name(member))
			} else {
				c.change("a request must now give the new member %s of %s", member, subject(old.name, what))
			}
		}
	}
	c.field = outer
	// Each body that the base took meets one choice of the head.
	if len(now.choices) == 0 {
		return
	}
	before := old.choices
	if len(before) == 0 {
		before = [][]string{nil}
	}
	for _, choice := range before {
		given := append(slices.Clone(old.required), choice...)
		if !slices.ContainsFunc(now.choices, func(wanted []string) bool { return len(missing(wanted, given)) == 0 }) {
			c.change("a request must now give one of the members of a new choice in %s", subject(old.name, what))
			return
		}
	}
}

// requestSuffixes end the names of the schemas of the requests of an entity.
var requestSuffixes = []string{"CreateRequest", "UpdateRequest"}

// entityOf gives the entity whose values the named schema of a collection operation describes, or empty: the entity
// of the collection has a schema of its name, one for each of its requests, and one for a patch of the collection.
func (c *apiComparison) entityOf(schema string) string {
	if c.entity == "" {
		return ""
	}
	name := schema
	for _, suffix := range requestSuffixes {
		name = strings.TrimSuffix(name, suffix)
	}
	if schema == c.entity || name == c.entity || strings.HasSuffix(schema, "PatchRequest") {
		return c.entity
	}
	return ""
}

// subject names a schema by its own name, else by the value that it describes.
func subject(name, what string) string {
	if name != "" {
		return name
	}
	return what
}

// additional compares the members that an object has beside the named ones: none for false, any for an absent key, or
// values of one schema.
func (c *apiComparison) additional(way direction, what string, before, after any) {
	if after == false && before != false && way == inRequest {
		c.change("%s no longer takes a member that the API does not name", what)
		return
	}
	old, typed := before.(map[string]any)
	if !typed {
		if _, now := after.(map[string]any); now && way == inRequest && before != false {
			c.change("%s now takes only one type for each other member", what)
		}
		return
	}
	if now, there := after.(map[string]any); there {
		c.schema(way, "a value of "+what, old, now)
	} else if after == false || way == inAnswer {
		c.change("%s no longer has other members of one type", what)
	}
}

// otherKeys refuses a change of a key that is not in known and that is no annotation: the check cannot tell what it
// means to a client.
func (c *apiComparison) otherKeys(what string, before, after map[string]any, known []string) {
	keys := map[string]bool{}
	for key := range before {
		keys[key] = true
	}
	for key := range after {
		keys[key] = true
	}
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		if slices.Contains(known, key) || reflect.DeepEqual(before[key], after[key]) || key == "x-stego-command" {
			continue
		}
		c.change("the key %s of %s changed, and stego cannot tell that the change is safe", key, what)
	}
}

// resolve follows the references of a value inside its document. A reference that leads nowhere gives nil.
func (d apiDocument) resolve(value any) any {
	for range maxSchemaParts {
		reference := jsonText(jsonObject(value)["$ref"])
		if reference == "" {
			return value
		}
		pointer, local := strings.CutPrefix(reference, "#/")
		if !local {
			return nil
		}
		value = any(d.root)
		for _, part := range strings.Split(pointer, "/") {
			value = jsonObject(value)[strings.NewReplacer("~1", "/", "~0", "~").Replace(part)]
		}
	}
	return nil
}

// jsonObject gives a JSON object, or nil for each other value.
func jsonObject(value any) map[string]any {
	out, _ := value.(map[string]any)
	return out
}

// jsonList gives a JSON array, or nil for each other value.
func jsonList(value any) []any {
	out, _ := value.([]any)
	return out
}

// jsonText gives a JSON string, or the empty string for each other value.
func jsonText(value any) string {
	out, _ := value.(string)
	return out
}

// jsonNumber gives a JSON number, and tells whether the value is one.
func jsonNumber(value any) (float64, bool) {
	literal, is := value.(json.Number)
	if !is {
		return 0, false
	}
	out, err := literal.Float64()
	return out, err == nil
}

// jsonPrinted gives a JSON value as the document writes it, or none for no value.
func jsonPrinted(value any) string {
	if value == nil {
		return "none"
	}
	data, err := json.Marshal(value)
	if err != nil {
		return "a value"
	}
	return string(data)
}

// missing gives each value of wanted that given does not hold.
func missing[T any](wanted, given []T) []T {
	var out []T
	for _, value := range wanted {
		if !slices.ContainsFunc(given, func(other T) bool { return reflect.DeepEqual(value, other) }) {
			out = append(out, value)
		}
	}
	return out
}

// without gives a copy of the object with no such key.
func without(value map[string]any, key string) map[string]any {
	out := maps.Clone(value)
	delete(out, key)
	return out
}

// baseRelease gives the record and the declaration of the release at the base ref, or nil when no release has run
// there, or when the declaration is not the one that the record names, which CheckBase refuses.
func baseRelease(base BaseSource) (*AppliedState, *types.ServiceDeclaration, error) {
	if base.Record == nil || base.Declaration == nil {
		return nil, nil, nil
	}
	state, err := decodeState(base.Record, ".stego/state.yaml at "+base.Ref)
	if err != nil {
		return nil, nil, err
	}
	if state.LastApplied == nil || HashBytes(base.Declaration) != state.LastApplied.ServiceHash {
		return nil, nil, nil
	}
	declared, _, err := parser.ReadServiceDeclaration(base.Declaration, "service.yaml at "+base.Ref)
	if err != nil {
		return nil, nil, err
	}
	return state.LastApplied, declared, nil
}
