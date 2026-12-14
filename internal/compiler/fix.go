package compiler

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/registry"
)

// FixChange is one change the fixer makes to the declaration: the path of the construct, as the rewrite names it
// with the index of each list item, and what the change does.
type FixChange struct {
	Path   string
	Change string
}

// UnfixableFault is one construct of the declaration that the rewrite cannot change, by its path with the index of
// each list item, and what the author does instead.
type UnfixableFault struct {
	Path   string
	Reason string
}

// FixResult is what the fixer gives for one declaration: the version it read and the version it writes, each
// change, each construct it cannot rewrite, and the new bytes of the declaration, which are nil when any construct
// cannot be rewritten.
type FixResult struct {
	From, To  string
	Changes   []FixChange
	Unfixable []UnfixableFault
	Data      []byte
}

// edit replaces the bytes from start to end of the declaration with text.
type edit struct {
	start, end int
	text       string
}

// Fix is the handler of the command Fix a declaration (ST-GEN-CMD06). It reads the declaration's bytes and the
// declaration versions the registry accepts, takes the declaration from its declaration version to the next
// accepted version by the registry's rewrite from it, and gives the new bytes (ST-GEN-UC10-R02). It renames each
// key the rewrite renames and states the new version, and leaves every other byte of the file as it is, so the diff
// of the declaration is the rewrite alone (ST-GEN-UC10-R05). It names each construct the rewrite cannot change,
// with its path, and then gives no bytes. It writes nothing: the caller writes the bytes to the declaration file
// alone. It refuses a declaration that is not a YAML mapping, one at the newest accepted version, and one whose
// version the registry has no rewrite from.
func Fix(data []byte, versions registry.DeclarationVersions) (*FixResult, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("service.yaml is not valid YAML: %w", err)
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("service.yaml is not a YAML mapping")
	}
	root := document.Content[0]
	from := registry.DefaultDeclarationVersion
	_, versionValue := mappingEntry(root, "declaration_version")
	if versionValue != nil {
		if versionValue.Kind != yaml.ScalarNode {
			return nil, errors.New("declaration_version is not a version")
		}
		from = versionValue.Value
	}
	to := versions.Next(from)
	if to == "" {
		return nil, fmt.Errorf("the declaration is at version %s, and the registry accepts no newer version (it accepts %s); there is nothing to fix", from, strings.Join(versions.Accepted, ", "))
	}
	rewrite := versions.Rewrite(from)
	if rewrite == nil {
		return nil, fmt.Errorf("the registry states no rewrite from declaration version %s to version %s, so stego fix cannot move the declaration; rewrite it by hand", from, to)
	}
	result := &FixResult{From: from, To: to}
	lines := lineStarts(data)
	var edits []edit
	for _, construct := range rewrite.Unfixable {
		for _, match := range matchKeys(root, strings.Split(construct.Path, "."), "") {
			result.Unfixable = append(result.Unfixable, UnfixableFault{Path: match.path, Reason: construct.Reason})
		}
	}
	for _, rename := range rewrite.Renames {
		for _, match := range matchKeys(root, strings.Split(rename.Path, "."), "") {
			if existing, _ := mappingEntry(match.parent, rename.To); existing != nil {
				result.Unfixable = append(result.Unfixable, UnfixableFault{Path: match.path,
					Reason: fmt.Sprintf("version %s renames it to %s, and the mapping already holds %s; keep one of them", to, rename.To, rename.To)})
				continue
			}
			if match.key.Style != 0 {
				result.Unfixable = append(result.Unfixable, UnfixableFault{Path: match.path,
					Reason: fmt.Sprintf("version %s renames it to %s, and the key is quoted; rename it by hand", to, rename.To)})
				continue
			}
			start, ok := offset(data, lines, match.key.Line, match.key.Column)
			if !ok || !bytes.HasPrefix(data[start:], []byte(match.key.Value)) {
				return nil, fmt.Errorf("the key at %s is not where the YAML reader found it", match.path)
			}
			edits = append(edits, edit{start: start, end: start + len(match.key.Value), text: rename.To})
			result.Changes = append(result.Changes, FixChange{Path: match.path, Change: "renamed to " + rename.To})
		}
	}
	sort.Slice(result.Unfixable, func(i, j int) bool { return result.Unfixable[i].Path < result.Unfixable[j].Path })
	if len(result.Unfixable) > 0 {
		return result, nil
	}
	// The new version takes the place of the old value, or comes as a new key after kind.
	if versionValue != nil {
		start, ok := offset(data, lines, versionValue.Line, versionValue.Column)
		end := start + len(versionValue.Value)
		if versionValue.Style == yaml.DoubleQuotedStyle || versionValue.Style == yaml.SingleQuotedStyle {
			end += 2
		}
		if !ok || end > len(data) {
			return nil, errors.New("the value of declaration_version is not where the YAML reader found it")
		}
		edits = append(edits, edit{start: start, end: end, text: strconv.Quote(to)})
	} else {
		kindKey, _ := mappingEntry(root, "kind")
		if kindKey == nil {
			return nil, errors.New("service.yaml has no kind, after which stego fix states the declaration version")
		}
		next := len(data)
		if kindKey.Line < len(lines) {
			next = lines[kindKey.Line]
		}
		if kindKey.Column != 1 || (next > 0 && data[next-1] != '\n') {
			return nil, errors.New("kind is not a key on a line of its own at the start of service.yaml, so stego fix cannot state the declaration version after it; add declaration_version by hand")
		}
		edits = append(edits, edit{start: next, end: next, text: "declaration_version: " + strconv.Quote(to) + "\n"})
	}
	result.Changes = append(result.Changes, FixChange{Path: "declaration_version", Change: fmt.Sprintf("from %s to %s", from, to)})
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	out := bytes.Clone(data)
	for _, e := range edits {
		out = append(out[:e.start:e.start], append([]byte(e.text), out[e.end:]...)...)
	}
	// The new declaration must read as YAML with the same shape, so a rewrite never leaves a broken file.
	var check yaml.Node
	if err := yaml.Unmarshal(out, &check); err != nil {
		return nil, fmt.Errorf("the rewrite gives no valid YAML: %w", err)
	}
	result.Data = out
	return result, nil
}

// keyMatch is one key of the declaration that a rewrite path names: the mapping that holds it, the key node and
// its path with the index of each list item.
type keyMatch struct {
	parent *yaml.Node
	key    *yaml.Node
	path   string
}

// matchKeys gives each key under the node that the path parts name, in the order of the file.
func matchKeys(node *yaml.Node, parts []string, prefix string) []keyMatch {
	if len(parts) == 0 || node == nil {
		return nil
	}
	join := func(name string) string {
		if prefix == "" {
			return name
		}
		return prefix + "." + name
	}
	part, last := parts[0], len(parts) == 1
	var matches []keyMatch
	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if part != "*" && key.Value != part {
				continue
			}
			if last {
				matches = append(matches, keyMatch{parent: node, key: key, path: join(key.Value)})
				continue
			}
			matches = append(matches, matchKeys(value, parts[1:], join(key.Value))...)
		}
	case yaml.SequenceNode:
		if part != "*" || last {
			return nil
		}
		for i, item := range node.Content {
			matches = append(matches, matchKeys(item, parts[1:], fmt.Sprintf("%s[%d]", prefix, i))...)
		}
	}
	return matches
}

// mappingEntry gives the key node and the value node of the key in the mapping, or nils.
func mappingEntry(mapping *yaml.Node, name string) (*yaml.Node, *yaml.Node) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == name {
			return mapping.Content[i], mapping.Content[i+1]
		}
	}
	return nil, nil
}

// lineStarts gives the byte offset of the start of each line.
func lineStarts(data []byte) []int {
	starts := []int{0}
	for i, b := range data {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// offset gives the byte offset of the line and the column, each from 1, where the YAML reader counts the column in
// characters.
func offset(data []byte, lines []int, line, column int) (int, bool) {
	if line < 1 || line > len(lines) || column < 1 {
		return 0, false
	}
	position := lines[line-1]
	for i := 1; i < column; i++ {
		if position >= len(data) || data[position] == '\n' {
			return 0, false
		}
		_, size := utf8.DecodeRune(data[position:])
		position += size
	}
	return position, true
}
