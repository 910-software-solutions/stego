package registry

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/internal/parser"
)

// DefaultDeclarationVersion is the declaration version of a declaration that states none, and the one version that
// a registry accepts when its policy file states no declaration versions: every declaration before the field is at
// this version (ST-GEN-UC10, ST-GEN-Q56).
const DefaultDeclarationVersion = "1"

// DeclarationVersions is the part of the registry policy file that names the declaration versions the registry
// accepts, from the oldest to the newest, and the rewrite from each version to the next one that stego fix
// carries out (ST-GEN-CMD06).
type DeclarationVersions struct {
	Accepted []string             `yaml:"accepted"`
	Rewrites []DeclarationRewrite `yaml:"rewrites,omitempty"`
}

// DeclarationRewrite is the rewrite of a declaration from one declaration version to the next: each key it renames
// mechanically, and each construct it cannot rewrite, which the author rewrites by hand.
type DeclarationRewrite struct {
	From      string               `yaml:"from"`
	To        string               `yaml:"to"`
	Renames   []KeyRename          `yaml:"renames,omitempty"`
	Unfixable []UnfixableConstruct `yaml:"unfixable,omitempty"`
}

// KeyRename renames a key of the declaration. Path is the key's path from the root of the declaration, its parts
// joined by dots, where * is any key of a mapping or any item of a list, and its last part is the key; To is the
// key's new name in the same mapping.
type KeyRename struct {
	Path string `yaml:"path"`
	To   string `yaml:"to"`
}

// UnfixableConstruct is a key of the declaration that the rewrite cannot change, by its path as KeyRename gives it,
// with what the author does instead.
type UnfixableConstruct struct {
	Path   string `yaml:"path"`
	Reason string `yaml:"reason"`
}

var (
	declarationVersion = regexp.MustCompile(`^[1-9][0-9]{0,5}$`)
	rewritePart        = regexp.MustCompile(`^(\*|[A-Za-z_][A-Za-z0-9_-]*)$`)
	rewriteKey         = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)
)

// AcceptedDeclarationVersions reads the declaration versions the registry accepts, and the rewrites between them,
// from the registry policy file (ST-SUP-EN01, Accepted declaration versions). A registry without a policy file, or
// whose policy file states no declaration versions, accepts DefaultDeclarationVersion alone. It refuses a policy
// file whose versions are not whole numbers from the oldest to the newest, or whose rewrites do not each go from
// one accepted version, or a version before the oldest, to the next accepted version, with a path that names a key.
func (r *Registry) AcceptedDeclarationVersions() (DeclarationVersions, error) {
	data, err := r.ReadFile(policyFile)
	if errors.Is(err, fs.ErrNotExist) {
		return DeclarationVersions{Accepted: []string{DefaultDeclarationVersion}}, nil
	}
	if err != nil {
		return DeclarationVersions{}, fmt.Errorf("the registry policy file %s: %w", policyFile, err)
	}
	policy, err := parser.ParseKind(data, policyFile, "policy", func(p *Policy) string { return p.Kind })
	if err != nil {
		return DeclarationVersions{}, err
	}
	if policy.DeclarationVersions == nil {
		return DeclarationVersions{Accepted: []string{DefaultDeclarationVersion}}, nil
	}
	versions := *policy.DeclarationVersions
	if err := versions.check(); err != nil {
		return DeclarationVersions{}, fmt.Errorf("the registry policy file %s: declaration_versions: %w", policyFile, err)
	}
	return versions, nil
}

func (v DeclarationVersions) check() error {
	if len(v.Accepted) == 0 {
		return errors.New("accepted names no declaration version")
	}
	previous := 0
	for _, version := range v.Accepted {
		number, err := versionNumber(version)
		if err != nil {
			return fmt.Errorf("accepted: %w", err)
		}
		if number <= previous {
			return fmt.Errorf("accepted: the versions are not each newer than the one before, from the oldest to the newest: %s", strings.Join(v.Accepted, ", "))
		}
		previous = number
	}
	seen := map[string]bool{}
	for _, rewrite := range v.Rewrites {
		from, err := versionNumber(rewrite.From)
		if err != nil {
			return fmt.Errorf("a rewrite from: %w", err)
		}
		if seen[rewrite.From] {
			return fmt.Errorf("two rewrites go from version %s", rewrite.From)
		}
		seen[rewrite.From] = true
		if next := v.Next(rewrite.From); next != rewrite.To {
			return fmt.Errorf("the rewrite from version %s goes to %q, and the next accepted version after it is %q", rewrite.From, rewrite.To, next)
		}
		if oldest, _ := versionNumber(v.Accepted[0]); from >= oldest && !slices.Contains(v.Accepted, rewrite.From) {
			return fmt.Errorf("the rewrite from version %s goes from a version that is neither accepted nor older than the oldest accepted version %s", rewrite.From, v.Accepted[0])
		}
		for _, rename := range rewrite.Renames {
			if err := checkRewritePath(rename.Path); err != nil {
				return fmt.Errorf("the rewrite from version %s: %w", rewrite.From, err)
			}
			if !rewriteKey.MatchString(rename.To) {
				return fmt.Errorf("the rewrite from version %s renames %s to %q, which is not a key", rewrite.From, rename.Path, rename.To)
			}
		}
		for _, construct := range rewrite.Unfixable {
			if err := checkRewritePath(construct.Path); err != nil {
				return fmt.Errorf("the rewrite from version %s: %w", rewrite.From, err)
			}
			if strings.TrimSpace(construct.Reason) == "" {
				return fmt.Errorf("the rewrite from version %s names %s as unfixable with no reason", rewrite.From, construct.Path)
			}
		}
	}
	return nil
}

// Next gives the oldest accepted version that is newer than the version, or "" when no accepted version is newer.
func (v DeclarationVersions) Next(version string) string {
	number, err := versionNumber(version)
	if err != nil {
		return ""
	}
	for _, accepted := range v.Accepted {
		if n, _ := versionNumber(accepted); n > number {
			return accepted
		}
	}
	return ""
}

// Rewrite gives the rewrite from the version, or nil when the registry states none.
func (v DeclarationVersions) Rewrite(from string) *DeclarationRewrite {
	for i := range v.Rewrites {
		if v.Rewrites[i].From == from {
			return &v.Rewrites[i]
		}
	}
	return nil
}

func versionNumber(version string) (int, error) {
	if !declarationVersion.MatchString(version) {
		return 0, fmt.Errorf("%q is not a declaration version, a whole number from 1", version)
	}
	return strconv.Atoi(version)
}

func checkRewritePath(path string) error {
	parts := strings.Split(path, ".")
	for _, part := range parts {
		if !rewritePart.MatchString(part) {
			return fmt.Errorf("the path %q is not keys and * joined by dots", path)
		}
	}
	if parts[len(parts)-1] == "*" {
		return fmt.Errorf("the path %q ends in *, not in a key", path)
	}
	return nil
}
