package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/compiler"
)

// These tests start from ST-GEN-TD03 and drive stego apply and stego drift through the binary, as a reviewer relies
// on the architecture view and model that apply wrote with the code (ST-GEN-UC09).

// architectureFiles are the view and the model that apply writes beside each other, which the record lists.
var architectureFiles = []string{compiler.ArchitectureViewFile, compiler.ArchitectureFile}

// editByte changes the last byte before the final line end of a file of the service.
func (s *smallService) editByte(t *testing.T, name string) string {
	t.Helper()
	original := s.read(t, name)
	text := strings.TrimRight(original, "\n")
	if text == "" {
		t.Fatalf("%s is empty", name)
	}
	last := text[len(text)-1]
	replacement := byte('x')
	if last == 'x' {
		replacement = 'y'
	}
	s.write(t, name, text[:len(text)-1]+string(replacement)+original[len(text):])
	return original
}

// inFixedOrder tells whether the model file is the model as the compiler encodes it: two-space indent and the keys
// of each object in the fixed order of the model's type (ST-GEN-DS04), with no key the type does not hold.
func inFixedOrder(t *testing.T, data []byte) bool {
	t.Helper()
	var model compiler.ArchitectureModel
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&model); err != nil {
		t.Fatalf("the model does not decode as the architecture model: %v", err)
	}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(&model); err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(buf.Bytes(), data)
}

// keepsOrder are the lists of elements that keep the order of the declaration or of the flow, not the order of their
// IDs (ST-GEN-DS04): the steps of a flow, the fields of an entity and the offers of a part.
var keepsOrder = map[string]bool{"steps": true, "fields": true, "offers": true}

// unsortedLists gives the path of each list of elements, objects with an id, that is not in the order of the IDs,
// other than the lists of keepsOrder.
func unsortedLists(value any, path string) []string {
	var found []string
	switch v := value.(type) {
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(v)) {
			found = append(found, unsortedLists(v[key], path+"."+key)...)
		}
	case []any:
		var ids []string
		for _, item := range v {
			if element, ok := item.(map[string]any); ok {
				if id, ok := element["id"].(string); ok {
					ids = append(ids, id)
				}
			}
		}
		name := path[strings.LastIndex(path, ".")+1:]
		if len(ids) == len(v) && len(ids) > 1 && !keepsOrder[name] && !slices.IsSorted(ids) {
			found = append(found, path)
		}
		for _, item := range v {
			found = append(found, unsortedLists(item, path+"[]")...)
		}
	}
	return found
}

// changeWords match the IDs and references of what the change of UC09-R01-T01 adds or removes: the entity Tag with
// its field label, its collection tags and resource type tag, and the fields body and title of Note; and the settings
// of Tag, whose IDs name its place in the declaration, entities[1].
var changeWords = regexp.MustCompile(`\bTag\b|\btags?\b|\blabel\b|\bbody\b|\btitle\b|\bentities\[1\]`)

// namesChange tells whether an element is one of the change: a string value of its own, such as its id or the
// element it is about, names a part of the change. A setting of the new entity has the ID of its place in the
// declaration, entities[1], and is about entity:Tag.
func namesChange(element map[string]any) bool {
	for _, value := range element {
		if text, ok := value.(string); ok && changeWords.MatchString(text) {
			return true
		}
	}
	return false
}

// operationCount matches the text of the relation of the caller to the service, which counts its operations: the
// change adds two operations, so that element changes too.
var operationCount = regexp.MustCompile(`^calls [0-9]+ operations?$`)

// withoutChange gives the decoded model without each list item that the change adds or removes: an element that
// names a part of the change (namesChange), or a reference whose text names one; and with the count of operations of the caller's
// relation left out. Two models that differ only by the change give the same value.
func withoutChange(value any) any {
	switch v := value.(type) {
	case string:
		if operationCount.MatchString(v) {
			return "calls some operations"
		}
		return v
	case map[string]any:
		out := map[string]any{}
		for key, item := range v {
			out[key] = withoutChange(item)
		}
		return out
	case []any:
		out := []any{}
		for _, item := range v {
			if text, ok := item.(string); ok && changeWords.MatchString(text) {
				continue
			}
			if element, ok := item.(map[string]any); ok && namesChange(element) {
				continue
			}
			out = append(out, withoutChange(item))
		}
		return out
	}
	return value
}

// firstDifference gives the path of the first place where two decoded values differ, or empty when they are equal.
func firstDifference(a, b any, path string) string {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return path
		}
		for _, key := range slices.Sorted(maps.Keys(x)) {
			if where := firstDifference(x[key], y[key], path+"."+key); where != "" {
				return where
			}
		}
		return ""
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return path
		}
		for i := range x {
			if where := firstDifference(x[i], y[i], fmt.Sprintf("%s[%d]", path, i)); where != "" {
				return where
			}
		}
		return ""
	}
	if !reflect.DeepEqual(a, b) {
		return fmt.Sprintf("%s (%v, then %v)", path, a, b)
	}
	return ""
}

func TestArchitectureReview(t *testing.T) {
	t.Parallel()
	t.Run("ST-GEN-UC09-R01-T01 The diff of the architecture model shows each element added, removed or changed, and nothing else", func(t *testing.T) {
		s := newSmallService(t)
		s.unreleased(t)
		if !strings.HasPrefix(compiler.ArchitectureFile, "architecture/") || !strings.HasPrefix(compiler.ArchitectureViewFile, "architecture/") {
			t.Fatalf("the model %s is not beside the view %s", compiler.ArchitectureFile, compiler.ArchitectureViewFile)
		}
		before := s.read(t, compiler.ArchitectureFile)
		declaration := strings.Replace(secondEntityDeclaration, "fields: [{name: title, type: string}]", "fields: [{name: body, type: string}]", 1)
		if declaration == secondEntityDeclaration {
			t.Fatal("the declaration of the fixture has no field title to replace")
		}
		s.write(t, "service.yaml", declaration)
		s.must(t, "apply")
		after := s.read(t, compiler.ArchitectureFile)
		decoded := map[string]any{}
		for name, text := range map[string]string{"before": before, "after": after} {
			if !inFixedOrder(t, []byte(text)) {
				t.Fatalf("the model %s the change is not indented with its keys in the fixed order of the model", name)
			}
			var value any
			if err := json.Unmarshal([]byte(text), &value); err != nil {
				t.Fatal(err)
			}
			if lists := unsortedLists(value, ""); len(lists) > 0 {
				t.Fatalf("the model %s the change holds lists that are not in the order of their IDs: %v", name, lists)
			}
			decoded[name] = value
		}
		// git diff of the model adds the lines of Tag and of body, and removes the lines of title.
		diff := git(t, s.service, "diff", "--", compiler.ArchitectureFile)
		shows := func(sign, id string) bool {
			for _, line := range strings.Split(diff, "\n") {
				if strings.HasPrefix(line, sign) && !strings.HasPrefix(line, sign+sign+sign) && strings.Contains(line, `"id": "`+id+`"`) {
					return true
				}
			}
			return false
		}
		for _, id := range []string{"entity:Tag", "field:Tag.label", "field:Note.body"} {
			if !shows("+", id) || shows("-", id) {
				t.Fatalf("git diff of the model does not add the element %s alone:\n%s", id, diff)
			}
		}
		if !shows("-", "field:Note.title") || shows("+", "field:Note.title") {
			t.Fatalf("git diff of the model does not remove the element field:Note.title:\n%s", diff)
		}
		if !strings.Contains(before, `"text": "calls 3 operations"`) || !strings.Contains(after, `"text": "calls 5 operations"`) {
			t.Fatalf("the relation of the caller does not count the operations 3, then 5:\n%s", diff)
		}
		if where := firstDifference(withoutChange(decoded["before"]), withoutChange(decoded["after"]), ""); where != "" {
			t.Fatalf("the model changed in more than the elements of Tag, body and title, first at %s:\n%s", where, diff)
		}
	})

	t.Run("ST-GEN-UC09-R02-T01 Drift fails and names the architecture view or model when either is edited", func(t *testing.T) {
		s := newSmallService(t)
		if _, _, err := s.stego(t, "drift"); err != nil {
			t.Fatalf("drift of the applied service failed: %v", err)
		}
		for i, edited := range architectureFiles {
			other := architectureFiles[1-i]
			original := s.editByte(t, edited)
			before := tree(t, s.parent)
			stdout, stderr, err := s.stego(t, "drift")
			output := stdout + stderr
			if err == nil {
				t.Fatalf("drift passed with one byte of %s changed:\n%s", edited, output)
			}
			if !strings.Contains(output, edited) || strings.Contains(output, other) {
				t.Fatalf("drift with %s edited does not name it alone:\n%s", edited, output)
			}
			if !maps.Equal(before, tree(t, s.parent)) {
				t.Fatal("drift changed a file")
			}
			s.write(t, edited, original)
		}
		if stdout, stderr, err := s.stego(t, "drift"); err != nil {
			t.Fatalf("drift after the files were restored failed: %v\n%s%s", err, stdout, stderr)
		}
	})

	t.Run("ST-GEN-UC09-R03-T01 A change that leaves every element as it was gives a byte-identical model file", func(t *testing.T) {
		s := newSmallService(t)
		model := s.read(t, compiler.ArchitectureFile)
		declaration := s.read(t, "service.yaml")
		audit, authorization := "audit: {level: change}\n", "authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}\n"
		if !strings.Contains(declaration, authorization+audit) {
			t.Fatalf("the declaration of the fixture does not state authorization before audit:\n%s", declaration)
		}
		changed := "# The notes service of the review test.\n" + strings.Replace(declaration, authorization+audit, audit+authorization, 1)
		s.write(t, "service.yaml", changed)
		s.must(t, "apply")
		if s.read(t, "service.yaml") != changed {
			t.Fatal("apply changed the declaration")
		}
		if got := s.read(t, compiler.ArchitectureFile); got != model {
			t.Fatalf("apply of a declaration with a comment and two keys moved changed the model file:\n%s", got)
		}
		if diff := git(t, s.service, "diff", "--", compiler.ArchitectureFile); diff != "" {
			t.Fatalf("git diff of the model file is not empty:\n%s", diff)
		}
	})

	t.Run("ST-GEN-UC09-R04-T01 Drift fails and names the record when the record cannot be read, and does not report the view as current", func(t *testing.T) {
		s := newSmallService(t)
		paths := append(s.generatedFiles(t), architectureFiles...)
		record := s.read(t, ".stego/state.yaml")
		// The record cut in half, inside a line, and cut at the end of each of its lines but the last, the record cut
		// after its first lines among them (security review sec-88, Y1 and Y4).
		cuts := []int{0, len(record) / 2}
		for i, c := range record[:len(record)-1] {
			if c == '\n' {
				cuts = append(cuts, i+1)
			}
		}
		if len(cuts) < 50 {
			t.Fatalf("the record has only %d lines", len(cuts))
		}
		// The first line of a record of format version 6, which holds no digest: a record that records no apply is
		// broken, not missing (security review sec-88, Y4).
		records := []string{"format_version: 6\n"}
		for _, cut := range cuts {
			records = append(records, record[:cut])
		}
		for cut, cutRecord := range records {
			s.write(t, ".stego/state.yaml", cutRecord)
			stdout, stderr, err := s.stego(t, "drift")
			output := stdout + stderr
			if err == nil {
				t.Fatalf("drift of the record cut %d passed:\n%s", cut, output)
			}
			if !strings.Contains(output, ".stego/state.yaml") || !strings.Contains(output, "broken") {
				t.Fatalf("drift of the record cut %d does not name the record as broken:\n%s", cut, output)
			}
			if reportsCurrent(output, paths) {
				t.Fatalf("drift of the record cut %d reports the view, the model or a generated file as current:\n%s", cut, output)
			}
		}
	})

	t.Run("ST-GEN-UC09-R04-T02 Drift fails and names the record when the record is broken, and does not report the view as current", func(t *testing.T) {
		s := newSmallService(t)
		paths := append(s.generatedFiles(t), architectureFiles...)
		record := s.read(t, ".stego/state.yaml")
		// brokenBy runs drift on the record that edit gives, and expects drift to fail, to name the record as
		// broken and to report nothing as current.
		brokenBy := func(name, edited string) {
			t.Helper()
			s.write(t, ".stego/state.yaml", edited)
			stdout, stderr, err := s.stego(t, "drift")
			output := stdout + stderr
			if err == nil {
				t.Fatalf("drift of the record with %s passed:\n%s", name, output)
			}
			if !strings.Contains(output, "broken") || !strings.Contains(output, "record") {
				t.Fatalf("drift does not name the record with %s as broken:\n%s", name, output)
			}
			if reportsCurrent(output, paths) {
				t.Fatalf("drift of the record with %s reports the view, the model or a generated file as current:\n%s", name, output)
			}
		}
		s.breakRecord(t)
		brokenBy("a registry reference that its input manifest does not hold", s.read(t, ".stego/state.yaml"))
		// A record edited by hand, with the hash of the view changed to another digest, and its digest line kept.
		line := regexp.MustCompile(`(?m)^(\s+architecture/index\.html: )([0-9a-f]{64})$`).FindStringSubmatch(record)
		if line == nil {
			t.Fatalf("the record lists no hash of the view:\n%s", record)
		}
		brokenBy("the hash of the view edited by hand", strings.Replace(record, line[0], line[1]+strings.Repeat("0", 64), 1))
		// A checkout that turns LF into CRLF: the fault names the line ends and the fix (security review sec-88, Y7).
		s.write(t, ".stego/state.yaml", strings.ReplaceAll(record, "\n", "\r\n"))
		stdout, stderr, _ := s.stego(t, "drift")
		if output := stdout + stderr; !strings.Contains(output, "CRLF line ends") || !strings.Contains(output, `".stego/state.yaml -text"`) {
			t.Fatalf("drift of the record with CRLF line ends does not name them and the fix:\n%s", output)
		}
		brokenBy("CRLF line ends", strings.ReplaceAll(record, "\n", "\r\n"))
	})

	t.Run("ST-GEN-UC09-R04-T03 Drift names the record as broken when it lacks a part that every compiler since format version 3 writes", func(t *testing.T) {
		s := newSmallService(t)
		record := s.read(t, ".stego/state.yaml")
		edit := func(pattern, replacement string) string {
			t.Helper()
			re := regexp.MustCompile(pattern)
			if !re.MatchString(record) {
				t.Fatalf("the record has no part %s:\n%s", pattern, record)
			}
			return re.ReplaceAllString(record, replacement)
		}
		// Each edit keeps the record readable and gives it its digest again, so only the missing part is at fault.
		cases := map[string]string{
			"no input manifest":                      edit(`(?ms)^    inputs:\n.*?^    compiler_build:`, "    compiler_build:"),
			"a service hash that is no digest":       edit(`(?m)^(    service_hash: )[0-9a-f]{64}$`, "${1}abc123"),
			"no generated file":                      edit(`(?ms)^    files:\n.*?^    project_files:`, "    project_files:"),
			"no archetype":                           edit(`(?ms)^    archetype:\n.*\z`, ""),
			"an entity field hash that is no digest": edit(`(?m)^(\s+hash: )[0-9a-f]{64}$`, "${1}q"),
			"a component digest that is no digest":   edit(`(?m)^(\s+sha: )[0-9a-f]{64}$`, "${1}r1"),
		}
		for name, edited := range cases {
			s.write(t, ".stego/state.yaml", sealRecord(edited))
			stdout, stderr, err := s.stego(t, "drift")
			output := stdout + stderr
			if err == nil || !strings.Contains(output, "broken") || !strings.Contains(output, ".stego/state.yaml") {
				t.Fatalf("drift of the record with %s did not name the record as broken: %v\n%s", name, err, output)
			}
		}
		// A record of format version 2, from before the input manifest was required, is read as before: drift of the
		// unchanged service with that record and no input manifest passes.
		legacy := regexp.MustCompile(`(?m)^format_version: [0-9]+$`).ReplaceAllString(unsealRecord(cases["no input manifest"]), "format_version: 2")
		s.write(t, ".stego/state.yaml", legacy)
		if stdout, stderr, err := s.stego(t, "drift"); err != nil {
			t.Fatalf("drift of the service with a record of format version 2 with no input manifest failed: %v\n%s%s", err, stdout, stderr)
		}
	})
}
