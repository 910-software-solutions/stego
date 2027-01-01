package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
	"gopkg.in/yaml.v3"
)

// exitStatus is an error that ends stego with its own exit status, after the command printed what it found.
type exitStatus struct {
	code   int
	reason string
}

func (e exitStatus) Error() string { return e.reason }

// compatUsage is the exit status of stego compat for a usage error or a base ref that it cannot read.
const compatUsage = 2

// compatGitTimeout bounds each git command that stego compat runs.
const compatGitTimeout = time.Minute

// runCompat implements stego compat (ST-GEN-CLI07): it reads the declaration and the record at the base ref from
// the service's repository, checks the head declaration in the working folder against them (ST-GEN-QRY04), and
// prints the base ref and its commit and each fault. It exits 0 with no fault, 1 with a fault, and 2 for a usage
// error, a ref that it cannot read, declaration checks of stego validate that cannot run for a cause other than the
// registry (declarationFaults), or an API that it cannot compare (compatAPIFaults). It writes nothing in the service
// folder. To compare the API with the base and the committed migrate.go with a new generation (warnUngenerated), it
// resolves the registry, which can clone it into the cache of the user, and runs go list, as stego plan does.
func runCompat(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("compat", flag.ContinueOnError)
	baseRef := fs.String("base", "", "the commit or branch of the version that runs now")
	structured := fs.Bool("json", false, "print the base and the faults as one JSON object")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return exitStatus{compatUsage, err.Error()}
	}
	if fs.NArg() != 0 || *baseRef == "" {
		return exitStatus{compatUsage, "compat takes --base <ref> and no argument: stego compat --base <ref> [--json]"}
	}
	if strings.HasPrefix(*baseRef, "-") {
		return exitStatus{compatUsage, fmt.Sprintf("the base ref %q starts with -, which git reads as an option", *baseRef)}
	}
	base, err := readBase(*baseRef)
	if err == nil {
		err = refuseMovedService(base)
	}
	if err != nil {
		return exitStatus{compatUsage, err.Error()}
	}
	head, err := parser.ParseServiceDeclaration("service.yaml")
	if err != nil {
		return err
	}
	check, err := compiler.CheckBase(base, head)
	if err != nil {
		return err
	}
	if err := relateFaults(&check, base, head); err != nil {
		return err
	}
	if check.Released && base.Declaration != nil {
		if err := warnLostRoles(base, head, os.Stderr); err != nil {
			return err
		}
	}
	// compat runs the declaration checks of stego validate on the head too, so a head that plan and apply refuse,
	// such as a retype whose conversion is not total, is never "No fault" (walkthrough 26, P3-CMP).
	validated, err := declarationFaults(&check, os.Stderr)
	if err != nil {
		return err
	}
	if err := warnRateLimits(check, base, head, os.Stderr); err != nil {
		return err
	}
	if err := warnGuestReach(check, base, head, os.Stderr); err != nil {
		return err
	}
	// compat generates nothing, so it takes the generated files of the head from the record of the head, which
	// stego apply writes and the drift check holds to the generated files (ST-GEN-INV38).
	headState, err := compiler.LoadState(".stego/state.yaml")
	if err != nil {
		return err
	}
	generated := generateHead()
	broken, err := compatAPIFaults(check, base, head, headState.LastApplied, generated)
	if err != nil {
		return err
	}
	check.Faults = append(check.Faults, broken...)
	if headState.LastApplied != nil {
		bodies, err := compiler.MigrationBodyFaults(base, headState.LastApplied.Files, recordedMigrateFiles(headState.LastApplied.Files))
		if err != nil {
			return err
		}
		check.Faults = append(check.Faults, bodies...)
		warnUngenerated(*baseRef, headState.LastApplied.Files, generated, os.Stderr)
	}
	if *structured {
		document, err := json.MarshalIndent(check, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(document))
	} else {
		fmt.Fprint(stdout, formatBaseCheck(check))
		if !validated && !check.HasFaults() {
			fmt.Fprintln(stdout, "The declaration checks of stego validate did not run, so this result holds only the compatibility with the base; run stego validate.")
		}
	}
	if check.HasFaults() {
		return exitStatus{1, fmt.Sprintf("the head declaration has %d fault(s) against the base ref %s", len(check.Faults), check.BaseRef)}
	}
	return nil
}

// warnLostRoles writes a warning for each role of the members of a tenant that the head takes out of the declaration
// (compiler.LostMemberRoles). It changes no fault and no exit status, because the app can have emptied the role.
func warnLostRoles(base compiler.BaseSource, head *types.ServiceDeclaration, stderr io.Writer) error {
	lost, err := compiler.LostMemberRoles(base, head)
	if err != nil {
		return err
	}
	for _, role := range lost {
		fmt.Fprintf(stderr, "warning: the head takes the role %s out of the roles of the members of a tenant. Each person who has it keeps it, with each permission that the authorization schema gives it, and after this release only an administrator of the tenant can take it from them. Take it from each person before this release, or give the new role its own name and move the people to it first\n", role)
	}
	return nil
}

// warnRateLimits warns on stderr of each change of the head that can refuse a request which the version that runs now
// serves (declaration.RateLimitChanges). It changes no fault and no exit status: a lower limit is the choice of the
// author, who tells the clients. With no release at the base there is no client.
func warnRateLimits(check compiler.BaseCheck, base compiler.BaseSource, head *types.ServiceDeclaration, stderr io.Writer) error {
	if !check.Released || base.Declaration == nil {
		return nil
	}
	declared, err := base.Read()
	if err != nil {
		return err
	}
	for _, change := range declaration.RateLimitChanges(declared, head) {
		fmt.Fprintf(stderr, "warning: %s; clients that the base serves can now get a 429, so tell them before you deploy (ST-DECL-INV124)\n", change)
	}
	return nil
}

// warnGuestReach warns on stderr of each operation that a share opens in the head and not at the base
// (declaration.GuestReachChanges): a guest who holds the share today gets it with the release, and nobody shared that with
// them. It changes no fault and no exit status, because the author may want it.
func warnGuestReach(check compiler.BaseCheck, base compiler.BaseSource, head *types.ServiceDeclaration, stderr io.Writer) error {
	if !check.Released || base.Declaration == nil || head.Tenancy == nil || head.Tenancy.Guests == nil {
		return nil
	}
	declared, err := parser.ParseServiceDeclarationFromBytes(base.Declaration, "service.yaml at "+base.Ref)
	if err != nil {
		return err
	}
	if declared.Tenancy == nil || declared.Tenancy.Guests == nil || declared.Authorization == nil {
		return nil // The base has no guest.
	}
	if base.Schema == nil {
		return fmt.Errorf("the base ref %s does not hold %s, the authorization schema of its service.yaml, so the check cannot tell what its guests reach", base.Ref, declared.Authorization.SchemaPath)
	}
	was, err := declaration.CompileAuthzSchema(declared.Authorization.SchemaPath, base.Schema)
	if err != nil {
		return fmt.Errorf("the authorization schema at the base ref %s: %w", base.Ref, err)
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return err
	}
	defer root.Close()
	is, err := declaration.ReadAuthzSchema(head, root.FS())
	if err != nil {
		return nil // The declaration checks of the head name the fault of its schema.
	}
	filled, tenancy := *head, *head.Tenancy // ParseServiceDeclaration fills no tenancy, and the head stays as it is.
	filled.Tenancy = &tenancy
	filled.FillTenancy()
	for _, change := range declaration.GuestReachChanges(declaration.GuestReach(declared, was), declaration.GuestReach(&filled, is)) {
		fmt.Fprintf(stderr, "warning: %s; nobody shared that with them, so tell the people who share, or use another share (ST-DECL-INV134)\n", change)
	}
	return nil
}

// ValidateRule is the rule of a fault of compat that a declaration check of stego validate gives; the fault names the
// rule of that check in its message (ST-GEN-CLI07, walkthrough 26, P3-CMP).
const ValidateRule = "ST-DECL-UC01"

// declarationFaults runs the declaration checks of stego validate on the head (compiler.Validate) and adds each error
// to the check as a fault of ValidateRule, with its own rule, path and message. When the registry does not resolve or
// load, which comes from outside the declaration, it gives false and writes a note to stderr with the cause class
// registry and never the error text; compat then says that its result holds only the compatibility with the base.
// Each other error of the checks, such as a fill manifest that does not parse, is an exitStatus of compatUsage with a
// fixed cause class and no error text: the checks did not run to their end, so compat never says No fault for it
// (security review of PR #499, L2).
func declarationFaults(check *compiler.BaseCheck, stderr io.Writer) (bool, error) {
	input, err := buildReconcilerInput()
	var result *compiler.ValidationResult
	if err == nil {
		// A fill with no evidence or no sign-off stays a warning of validate, which plan and apply refuse: compat
		// holds the declaration, not the evidence of the fills.
		input.WarnUnproved = true
		result, err = compiler.Validate(input)
	}
	if err != nil {
		class := validateCause(err)
		if class == "registry" {
			fmt.Fprintln(stderr, "note: compat did not run the declaration checks of stego validate (cause: registry); run stego validate to see the cause.")
			return false, nil
		}
		return false, exitStatus{compatUsage, fmt.Sprintf("compat could not run the declaration checks of stego validate (cause: %s); run stego validate to see the cause", class)}
	}
	for _, fault := range result.Errors {
		check.Faults = append(check.Faults, compiler.BaseFault{Rule: ValidateRule, Message: "stego validate refuses the head: " + fault.Prose()})
	}
	return true, nil
}

// validateCause gives the fixed cause class of an error of compiler.Validate, which compat prints in place of the
// error text: registry for a registry that does not resolve or load, fill for a fill that cannot be read or checked, and
// declaration for each other error.
func validateCause(err error) string {
	var resolved *registryResolveError
	var loaded *compiler.RegistryLoadError
	var fill *compiler.FillError
	switch {
	case errors.As(err, &resolved), errors.As(err, &loaded):
		return "registry"
	case errors.As(err, &fill):
		return "fill"
	}
	return "declaration"
}

// formatWarnings gives each warning of the check as text: the entity and the field, what the author must know, and for
// a warning of old values one line for each store of them (ST-GEN-UC14-R06).
func formatWarnings(warnings []compiler.BaseWarning) string {
	var out strings.Builder
	for _, w := range warnings {
		if len(w.Stores) == 0 {
			fmt.Fprintf(&out, "warning %s %s.%s: %s\n", w.Rule, w.Entity, w.Field, w.Message)
			continue
		}
		// The message names the stores in one sentence for the JSON output; the text gives each on a line of its own.
		message, _, _ := strings.Cut(w.Message, " for this long: ")
		fmt.Fprintf(&out, "warning %s %s.%s: %s for this long:\n", w.Rule, w.Entity, w.Field, message)
		for _, s := range w.Stores {
			fmt.Fprintf(&out, "  %s: %s\n", s.Store, s.Retention)
		}
	}
	return out.String()
}

// formatBaseCheck gives the check as text: the base it took, each warning, then each fault with its entity, field, rule
// and the schema changes to declare.
func formatBaseCheck(check compiler.BaseCheck) string {
	var out strings.Builder
	fmt.Fprintf(&out, "Base: %s at commit %s, taken as the version that runs now.\n", check.BaseRef, check.BaseCommit)
	out.WriteString(formatRenamed(check))
	if !check.Released {
		out.WriteString("No fault: the base holds no record, so no release of the service has run, and any stored shape is accepted.\n")
		return out.String()
	}
	out.WriteString(formatWarnings(check.Warnings))
	if !check.HasFaults() {
		out.WriteString("No fault: the head can run beside the base on a database with rows.\n")
		return out.String()
	}
	for _, fault := range check.Faults {
		where := fault.Entity
		if fault.Field != "" {
			where += "." + fault.Field
		}
		if where == "" {
			where = "declaration"
		}
		fmt.Fprintf(&out, "fault %s %s: %s\n", fault.Rule, where, fault.Message)
		for _, change := range fault.Declare {
			fmt.Fprintf(&out, "  declare: %s\n", change)
		}
	}
	return out.String()
}

// formatRenamed gives one line for each thing whose name is not its ID (ST-GEN-INV44): when two new names
// have each other's ID, no check can see it, and only the author who reads these lines can.
func formatRenamed(check compiler.BaseCheck) string {
	var out strings.Builder
	for _, renamed := range check.Renamed {
		fmt.Fprintf(&out, "renamed: %s\n", renamed)
	}
	return out.String()
}

// readBase reads the base ref from the Git repository that holds the working folder: the commit it resolves to,
// and service.yaml and .stego/state.yaml of the service folder at that commit. A file that the commit does not
// hold at that path is nil. Every other failure to read the commit or a file fails, so that an unreadable file is
// never taken as an absent one; a file that is no regular file, or that is larger than a declaration may be, is
// refused before it is read.
func readBase(ref string) (compiler.BaseSource, error) {
	base := compiler.BaseSource{Ref: ref}
	prefix, err := compatGit("rev-parse", "--show-prefix")
	if err != nil {
		return base, fmt.Errorf("the working folder is not in a Git repository, so the base ref %s cannot be read: %w", ref, err)
	}
	commit, err := compatGit("rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		if empty, emptyErr := noCommit(); emptyErr == nil && empty {
			return base, fmt.Errorf("the base ref %s names no commit of the service's repository, which has no commit: for the first release, run with no --base", ref)
		}
		return base, fmt.Errorf("the base ref %s names no commit of the service's repository", ref)
	}
	base.Commit = strings.TrimSpace(string(commit))
	folder := string(bytes.TrimSpace(prefix))
	for _, file := range []struct {
		name   string
		target *[]byte
	}{{"service.yaml", &base.Declaration}, {".stego/state.yaml", &base.Record}} {
		data, found, err := readBaseFile(base.Commit, folder+file.name)
		if err != nil {
			return base, fmt.Errorf("read %s at the base ref %s (commit %s): %w", folder+file.name, ref, base.Commit, err)
		}
		if found {
			*file.target = data
		}
	}
	// The generated schema manifest tells which declared invariants the release of the base gave the database.
	if base.Declaration != nil && base.Record != nil {
		file := folder + "out/" + compiler.BaseManifestFile
		data, found, err := readBaseFile(base.Commit, file)
		if err != nil {
			return base, fmt.Errorf("read %s at the base ref %s (commit %s): %w", file, ref, base.Commit, err)
		}
		if found {
			base.Manifest = data
		}
	}
	// The schema that the base declaration binds, which the check of the relations reads (compiler.RelateFaults). A
	// declaration that does not parse is left to the check, which refuses it; a path that is not clean is not read.
	if base.Declaration != nil {
		if declared, _, err := parser.ReadServiceDeclaration(base.Declaration, "service.yaml at "+ref); err == nil && declared.Authorization != nil {
			if schemaPath := declared.Authorization.SchemaPath; schemaPath != "" && fs.ValidPath(schemaPath) && path.Clean(schemaPath) == schemaPath {
				data, found, err := readBaseFile(base.Commit, folder+schemaPath)
				if err != nil {
					return base, fmt.Errorf("read %s at the base ref %s (commit %s): %w", folder+schemaPath, ref, base.Commit, err)
				}
				if found {
					base.Schema = data
				}
			}
		}
	}
	return base, nil
}

// relateFaults adds to the check the faults of the relations that the head writes for the rows of the base and the
// base does not, with no relate step (compiler.RelateFaults), from the schema that the head binds in the working
// folder. With no release at the base there is no row, so it reads no schema.
func relateFaults(check *compiler.BaseCheck, base compiler.BaseSource, head *types.ServiceDeclaration) error {
	if !check.Released {
		return nil
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return err
	}
	defer root.Close()
	schema, err := declaration.ReadAuthzSchema(head, root.FS())
	if err != nil {
		return err
	}
	faults, err := compiler.RelateFaults(*check, base, head, schema)
	if err != nil {
		return err
	}
	check.Faults = append(check.Faults, faults...)
	return nil
}

// readBaseFile reads one file of a commit by its path from the root of the repository, and tells whether the
// commit holds it. It reads at most the bytes of a declaration.
func readBaseFile(commit, name string) ([]byte, bool, error) {
	return readBaseFileUpTo(commit, name, parser.MaxDocumentBytes)
}

// readBaseFileUpTo is readBaseFile for a file of at most limit bytes.
func readBaseFileUpTo(commit, name string, limit int64) ([]byte, bool, error) {
	listing, err := compatGit("ls-tree", "-z", "--full-tree", commit, "--", name)
	if err != nil {
		return nil, false, err
	}
	if len(listing) == 0 {
		return nil, false, nil
	}
	entry, path, ok := strings.Cut(strings.TrimSuffix(string(listing), "\x00"), "\t")
	fields := strings.Fields(entry)
	if !ok || path != name || len(fields) != 3 || fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") {
		return nil, false, fmt.Errorf("the commit holds %s as %q, which is no regular file", name, entry)
	}
	data, err := readBlob(fields[2], limit)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// readBlob reads one blob of at most limit bytes.
func readBlob(blob string, limit int64) ([]byte, error) {
	size, err := compatGit("cat-file", "-s", blob)
	if err != nil {
		return nil, err
	}
	if n, err := strconv.ParseInt(strings.TrimSpace(string(size)), 10, 64); err != nil || n > limit {
		return nil, fmt.Errorf("the file has %s bytes; at most %d are read", strings.TrimSpace(string(size)), limit)
	}
	data, err := compatGit("cat-file", "blob", blob)
	if err != nil {
		return nil, err
	}
	return append([]byte{}, data...), nil
}

// refuseMovedService refuses a base that holds no release at the path of the service folder while a release of the
// service may have run, because the check would accept any stored shape then: the folder can have moved, also onto a
// service.yaml that the base holds with no record, the base can be from before the release, or its record can be one
// that git shows as a link. A repository can hold more than one service, so a record of a release at another path is no
// sign of a move by itself: movedService tells whether the service is new. A new service that has a record already gets
// a warning, because a release from another branch than the default one leaves no sign that the check can read, and so
// does one that holds each entity of a release (warnSameEntities).
//
// When no release is in sight, the first release of a service, the check refuses only what it finds: a clone with a
// cut history or with no default branch passes, as in an ordinary CI checkout.
func refuseMovedService(base compiler.BaseSource) error {
	declared := base.Declaration != nil
	if declared && base.Record != nil {
		// compiler.CheckBase compares with this release, and refuses a record that it cannot read.
		if _, released, err := compiler.RecordedRelease(base.Record, ".stego/state.yaml"); err != nil || released {
			return nil
		}
	}
	state, err := compiler.LoadState(".stego/state.yaml")
	if err != nil {
		return err
	}
	released, err := releasedServices(base.Commit)
	if err != nil {
		return fmt.Errorf("read the records of the base ref %s (commit %s): %w", base.Ref, base.Commit, err)
	}
	reason, seen, err := movedService(base, state, released)
	if err != nil {
		return err
	}
	holds := "holds no service.yaml at the path of this service folder"
	if declared {
		holds = "holds the service.yaml of this service folder with no record of a release"
	}
	if reason != "" {
		return fmt.Errorf("the base ref %s (commit %s) %s, and %s", base.Ref, base.Commit, holds, reason)
	}
	if err := warnSameEntities(seen); err != nil {
		return err
	}
	if state.LastApplied != nil && !declared {
		fmt.Fprintf(os.Stderr, "WARNING: the base ref %s (commit %s) holds no release of the service %q, so this is taken as its first release. If a release of it runs already, name the commit of that release with --base.\n", base.Ref, base.Commit, state.LastApplied.ServiceName)
	}
	return nil
}

// movedService gives why the service in the working folder can be a released one, with what to do, or an empty text
// when it is a new service. The state is the record of the service folder, and released holds the releases of the
// base tree. The service is new only when all of these hold:
//
//   - the record of the service folder, if any, is of this service and not of a copied folder;
//   - no release in the trees of the base, of the common commits of the base and HEAD, and of the default branch is
//     of this service, by its folder or its name;
//   - no released folder moved away (movedAway);
//   - no commit in the history of the base and of the default branch removed a release of this service, which can
//     run on after its folder is gone.
//
// With a history that is cut, with no common commit, or with no default branch, it is not new when a release is in
// sight: when the base tree holds one, or the folder has a record and the base holds no service.yaml for it. With no
// release in sight those three only leave out the part that they make impossible.
//
// For a new service, seen holds each release that the check read.
func movedService(base compiler.BaseSource, state *compiler.State, released []releasedService) (reason string, seen []releasedService, err error) {
	baseCommit := base.Commit
	inSight := len(released) > 0 || (state.LastApplied != nil && base.Declaration == nil)
	data, err := parser.ReadDocument("service.yaml")
	if err != nil {
		return "", nil, err
	}
	declared, err := parser.ParseServiceDeclarationFromBytes(data, "service.yaml")
	if err != nil {
		return "", nil, err
	}
	prefix, err := compatGit("rev-parse", "--show-prefix")
	if err != nil {
		return "", nil, err
	}
	folder := strings.TrimSuffix(strings.TrimSuffix(string(prefix), "\n"), "/")
	names := []string{"", declared.Name}
	if state.LastApplied != nil && base.Declaration != nil {
		// A folder that moved onto the declaration of the base can keep the record of its old name.
		names = append(names, state.LastApplied.ServiceName)
	}
	// own gives the first release that can be of this service.
	own := func(services []releasedService) (releasedService, bool) {
		for _, service := range services {
			if service.folder == folder || slices.Contains(names, service.name) {
				return service, true
			}
		}
		return releasedService{}, false
	}
	const moved = "if the service folder moved, run the check from the folder at the path that the base holds"
	if service, ok := own(released); ok {
		return fmt.Sprintf("it holds %s: %s; if this is another service, give it a name of its own", service, moved), nil, nil
	}
	if base.Declaration == nil && state.LastApplied != nil && state.LastApplied.ServiceName != declared.Name {
		return fmt.Sprintf("the record of the service folder names the service %q and service.yaml names %q: if the folder is a copy of another service, remove .stego/state.yaml from it", state.LastApplied.ServiceName, declared.Name), nil, nil
	}
	// In a cut history git can find no common commit, or an older one than the right one, in which a service that the
	// change moved is not released yet, so that the base seems to have gained it later. An ordinary check, of a service
	// that has a release in the base, does not come here and needs no history.
	shallow, err := compatGit("rev-parse", "--is-shallow-repository")
	if err != nil {
		return "", nil, err
	}
	whole := strings.TrimSpace(string(shallow)) == "false"
	if !whole && inSight {
		return "the history of this clone is cut, so the check cannot tell a new service from one that moved: fetch the whole history with git fetch --unshallow, or in a GitHub workflow with fetch-depth: 0 of actions/checkout, and run the check again", nil, nil
	}
	seen = append(seen, released...)
	if whole {
		common, err := compatGit("merge-base", "--all", baseCommit, "HEAD")
		if err != nil && inSight {
			return "the base and HEAD have no common commit, so the check cannot tell a new service from one that moved: name a base that holds this folder, or one that HEAD began from", nil, nil
		}
		for _, commit := range strings.Fields(string(common)) {
			before, err := releasedServices(commit)
			if err != nil {
				return "", nil, fmt.Errorf("read the records of the common commit %s of the base and HEAD: %w", commit, err)
			}
			if service, ok := own(before); ok {
				return fmt.Sprintf("the common commit %s of the base and HEAD holds %s, so a release of this service can run: name a base that holds this folder", commit, service), nil, nil
			}
			service, away, err := movedAway(commit, before, released)
			if err != nil {
				return "", nil, err
			}
			if away {
				return fmt.Sprintf("it, or the common commit %s of the base and HEAD, holds %s, and that folder no longer holds this service with its record: %s; if that service was removed or got another name, merge that change first", commit, service, moved), nil, nil
			}
		}
		service, away, err := movedOnBranch(baseCommit, released)
		if err != nil {
			return "", nil, err
		}
		if away {
			return fmt.Sprintf("it holds %s, and this branch held that folder and no longer holds this service there with its record: %s; if that service was removed or got another name, merge that change first", service, moved), nil, nil
		}
	}
	refs, unnamed, err := defaultBranches()
	if err != nil {
		return "", nil, err
	}
	if unnamed && inSight {
		return "origin has branches here, and none of them is known as its default branch, so the check cannot tell whether a release of this service has run: run git remote set-head origin --auto, or name a base that holds this folder", nil, nil
	}
	if len(refs) == 0 && inSight {
		return "the repository has no default branch that tells whether a release of this service has run: fetch the default branch of origin, or name a base that holds this folder", nil, nil
	}
	for _, ref := range refs {
		services, err := releasedServices(ref)
		if err != nil {
			return "", nil, fmt.Errorf("read the records of %s: %w", ref, err)
		}
		same, err := sameRelease(base, ref, folder, data)
		if err != nil {
			return "", nil, fmt.Errorf("read the files of this service at %s: %w", ref, err)
		}
		if same {
			services = slices.DeleteFunc(services, func(s releasedService) bool { return s.folder == folder })
		}
		seen = append(seen, services...)
		if service, ok := own(services); ok {
			return fmt.Sprintf("%s holds %s, so a release of this service can run: name a base that holds the release", ref, service), nil, nil
		}
	}
	if !whole {
		return "", seen, nil
	}
	removed, err := removedServices(append([]string{baseCommit}, refs...))
	if err != nil {
		return "", nil, fmt.Errorf("read the records of releases that the history of the base and of the default branch removed: %w", err)
	}
	if service, ok := own(removed); ok {
		return fmt.Sprintf("its history, or that of the default branch, removed %s in the commit %s, so a release of this service can run on: name the last commit that held the service with --base; if this is another service, give it a name and a folder of its own", service, service.removedBy), nil, nil
	}
	seen = append(seen, removed...)
	return "", seen, nil
}

// sameRelease tells whether the default branch ref holds the working folder itself, its service.yaml and its record byte
// for byte, while the base holds the service.yaml with no record: the check then runs after the change that made the
// first release came to the default branch, such as in the CI of a push to it, and that change is the one it checks.
func sameRelease(base compiler.BaseSource, ref, folder string, declaration []byte) (bool, error) {
	if base.Declaration == nil {
		return false, nil
	}
	record, err := os.ReadFile(".stego/state.yaml")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	for name, want := range map[string][]byte{"service.yaml": declaration, ".stego/state.yaml": record} {
		got, found, err := readBaseFile(ref, path.Join(folder, name))
		if err != nil || !found || !bytes.Equal(got, want) {
			return false, err
		}
	}
	return true, nil
}

// maxRemovedRecords bounds the records that removedServices reads in one history.
const maxRemovedRecords = 1024

// removedServices gives each release whose record a commit in the history of the commits removed, such as a service
// that was taken out, or whose first change was reverted, while its release runs on. It reads each parent of a merge.
// A record that gives no name, or that cannot be read, takes the name in the service.yaml beside it.
func removedServices(commits []string) ([]releasedService, error) {
	// The options undo the settings of the caller that change what git log prints.
	args := []string{"-c", "log.diffMerges=separate", "-c", "diff.relative=false", "log", "--format=%x01%H %P", "--raw", "--no-abbrev", "-z", "-m",
		"--diff-filter=D", "--no-renames", "--no-color", "--no-show-signature", "--end-of-options"}
	args = append(append(args, commits...), "--", ":(top,glob).stego/state.yaml", ":(top,glob)**/.stego/state.yaml",
		":(top,glob).stego", ":(top,glob)**/.stego")
	listing, err := compatGit(args...)
	if err != nil {
		return nil, err
	}
	var services []releasedService
	var commit string
	var parents []string
	seen := map[string]bool{}
	parts := strings.Split(string(listing), "\x00")
	for i := 0; i < len(parts); i++ {
		part := strings.TrimPrefix(parts[i], "\n")
		if header, ok := strings.CutPrefix(part, "\x01"); ok {
			names := strings.Fields(header)
			if len(names) == 0 {
				return nil, fmt.Errorf("git log gave the commit %q", header)
			}
			commit, parents = names[0], names[1:]
			continue
		}
		if part == "" {
			continue
		}
		// An entry is ":<mode> <mode> <blob> <blob> D", and the path is the next part.
		fields := strings.Fields(part)
		if len(fields) != 5 || !strings.HasPrefix(part, ":") || commit == "" || i+1 == len(parts) {
			return nil, fmt.Errorf("git log gave the entry %q", part)
		}
		i++
		name, blob := parts[i], fields[2]
		// The path of .stego also gives the other files below such a folder.
		if path.Base(name) != ".stego" && path.Base(name) != "state.yaml" || path.Base(name) == "state.yaml" && path.Base(path.Dir(name)) != ".stego" {
			continue
		}
		if seen[name+"\x00"+blob] {
			continue
		}
		seen[name+"\x00"+blob] = true
		if len(seen) > maxRemovedRecords {
			return nil, fmt.Errorf("the history removed more than %d records", maxRemovedRecords)
		}
		folder, service := strings.TrimSuffix(strings.TrimSuffix(name, ".stego"), "/"), ""
		// A .stego that was no folder, such as a symbolic link to one, counts as a record that cannot be read.
		if record, ok := strings.CutSuffix(name, ".stego/state.yaml"); ok {
			data, err := readBlob(blob, parser.MaxDocumentBytes)
			if err != nil {
				return nil, fmt.Errorf("the record %s that the commit %s removed: %w", name, commit, err)
			}
			recorded, released, err := compiler.RecordedRelease(data, name)
			if err == nil && !released {
				continue
			}
			folder = strings.TrimSuffix(record, "/")
			if err == nil {
				service = recorded
			}
		}
		for _, parent := range parents {
			if service != "" {
				break
			}
			if service, _, err = serviceNameAt(parent, folder); err != nil {
				return nil, err
			}
		}
		services = append(services, releasedService{folder: folder, name: service, removedBy: commit, at: parents})
	}
	return services, nil
}

// movedOnBranch gives a service with a release in the base whose folder this branch held with a release, in HEAD or in a
// commit since the base, and that the working tree no longer holds. The common commit does not show such a move when the
// branch goes on after its squash merge: the folder came to the base with the merge, and to the branch before it.
func movedOnBranch(baseCommit string, released []releasedService) (releasedService, bool, error) {
	if len(released) == 0 {
		return releasedService{}, false, nil
	}
	held, err := releasedServices("HEAD")
	if err != nil {
		return releasedService{}, false, fmt.Errorf("read the records of HEAD: %w", err)
	}
	removed, err := removedServices([]string{"HEAD", "^" + baseCommit})
	if err != nil {
		return releasedService{}, false, fmt.Errorf("read the records of releases that this branch removed: %w", err)
	}
	folders := map[string]bool{}
	for _, service := range append(held, removed...) {
		folders[service.folder] = true
	}
	released = slices.DeleteFunc(slices.Clone(released), func(s releasedService) bool { return !folders[s.folder] })
	return movedAway(baseCommit, released, nil)
}

// warnSameEntities writes a warning for a service that is taken as new and declares each entity of a release that the
// check read. Git shows the same for a released service that moved and got another name, with a copy left behind or
// with a base from after its folder went, and for a new service that began as a copy of another one. So the check
// cannot refuse it: a new service would have no way out. The line id tells the two apart (ST-DECL-INV125).
func warnSameEntities(seen []releasedService) error {
	data, err := parser.ReadDocument("service.yaml")
	if err != nil {
		return err
	}
	entities, warned := declaredEntities(data), map[string]bool{"": true}
	for _, service := range seen {
		for _, commit := range service.at {
			older, found, err := readBaseFile(commit, path.Join(service.folder, "service.yaml"))
			if err != nil {
				return err
			}
			names := declaredEntities(older)
			if !found || warned[service.name] || len(names) == 0 || slices.ContainsFunc(names, func(name string) bool { return !slices.Contains(entities, name) }) {
				continue
			}
			held := "is in the commit " + commit
			if service.removedBy != "" {
				held = "was removed in the commit " + service.removedBy
			}
			fmt.Fprintf(os.Stderr, "WARNING: this service is taken as new, and it declares each entity of the service %q, whose release in %s %s. If it is that service with a new name, its database holds rows, and nothing here was checked against them: write id: %s in service.yaml, and run the check again. If it is another service, it needs a database of its own.\n", service.name, service.place(), held, service.name)
			warned[service.name] = true
		}
	}
	return nil
}

// declaredEntities gives the permanent ID of each entity in the bytes of a service.yaml, as declaredName reads a name.
func declaredEntities(data []byte) []string {
	var declared struct {
		Entities []declaredThing `yaml:"entities"`
	}
	if err := yaml.Unmarshal(data, &declared); err != nil {
		return nil
	}
	var ids []string
	for _, entity := range declared.Entities {
		ids = append(ids, entity.permanentID())
	}
	return ids
}

// declaredThing is a service or an entity as a declaration names it.
type declaredThing struct {
	Name string `yaml:"name"`
	ID   string `yaml:"id"`
}

// permanentID is the id, or the name of a thing with none (ST-DECL-INV125).
func (d declaredThing) permanentID() string {
	if d.ID != "" {
		return d.ID
	}
	return d.Name
}

// movedAway gives a released service whose folder the change moved or removed: one with a release in the common
// commit of the base and HEAD, or with a release in the base and a service.yaml in the common commit, that the folder
// in the working tree no longer holds under a name that it had. Where the common commit records the release, the
// working tree must hold a record too. A service that the base gained after the common commit is not in the working
// tree, and it did not move.
func movedAway(commit string, before, released []releasedService) (releasedService, bool, error) {
	root, err := compatGit("rev-parse", "--show-toplevel")
	if err != nil {
		return releasedService{}, false, err
	}
	recorded := map[string]bool{}
	for _, service := range before {
		recorded[service.folder] = true
	}
	for _, service := range append(append([]releasedService{}, before...), released...) {
		name, found, err := serviceNameAt(commit, service.folder)
		if err != nil {
			return releasedService{}, false, err
		}
		if !found && !recorded[service.folder] {
			continue
		}
		folder := filepath.Join(strings.TrimSuffix(string(root), "\n"), filepath.FromSlash(service.folder))
		if !holdsService(folder, recorded[service.folder], service.name, name) {
			return service, true, nil
		}
	}
	return releasedService{}, false, nil
}

// serviceNameAt gives the name in the service.yaml of a folder at a commit, which is empty when the file gives none,
// and tells whether the commit holds the file.
func serviceNameAt(commit, folder string) (string, bool, error) {
	data, found, err := readBaseFile(commit, path.Join(folder, "service.yaml"))
	if err != nil || !found {
		return "", false, err
	}
	return declaredName(data), true, nil
}

// declaredName gives the permanent ID of the service in the bytes of a service.yaml, which is its name when it has no
// id, as the record names the service, or an empty name when they give none. It
// reads only the name, because another service can need another version of STEGO.
func declaredName(data []byte) string {
	var declared declaredThing
	if err := yaml.Unmarshal(data, &declared); err != nil {
		return ""
	}
	return declared.permanentID()
}

// holdsService tells whether a folder of the working tree holds a service.yaml with one of the names, and, when it
// must, a record of a release. A file that is absent or cannot be read gives false, so the check refuses.
func holdsService(folder string, withRecord bool, names ...string) bool {
	data, err := parser.ReadDocument(filepath.Join(folder, "service.yaml"))
	if err != nil {
		return false
	}
	if name := declaredName(data); name == "" || !slices.Contains(names, name) {
		return false
	}
	if !withRecord {
		return true
	}
	state, err := compiler.LoadState(filepath.Join(folder, ".stego", "state.yaml"))
	return err == nil && state.LastApplied != nil
}

// defaultBranches gives each ref that can hold the default branch: the branches of origin, else the local ones. A
// local main can be older than the main of origin, so it counts only in a repository that holds no branch of origin.
// unnamed tells that origin has branches and none of them is known as the default one, such as a trunk with no
// refs/remotes/origin/HEAD.
func defaultBranches() (refs []string, unnamed bool, err error) {
	for _, names := range [][]string{
		{"refs/remotes/origin/HEAD", "refs/remotes/origin/main", "refs/remotes/origin/master"},
		{"refs/remotes/origin/"},
		{"refs/heads/main", "refs/heads/master"},
	} {
		listing, err := compatGit(append([]string{"for-each-ref", "--format=%(refname)"}, names...)...)
		if err != nil {
			return nil, false, err
		}
		if refs := strings.Fields(string(listing)); len(refs) > 0 {
			if names[0] == "refs/remotes/origin/" {
				return nil, true, nil
			}
			return refs, false, nil
		}
	}
	return nil, false, nil
}

// releasedService is one release that the tree of a commit records: the folder from the root of the repository, which
// is empty for the root, and the name of the service. The name is empty when the record cannot be read or holds none.
// removedBy is the commit that removed the record, for a release of removedServices. at are the commits that hold it:
// the one of the tree, or the parents of removedBy.
type releasedService struct {
	folder, name, removedBy string
	at                      []string
}

// place gives the folder as a part of a message.
func (s releasedService) place() string {
	if s.folder == "" {
		return "the root"
	}
	return s.folder
}

// String gives the release as a part of a message.
func (s releasedService) String() string {
	folder := s.place()
	if s.name == "" {
		return fmt.Sprintf("the record of a release in %s, which cannot be read or names no service", folder)
	}
	return fmt.Sprintf("the record of a release in %s, of the service %q", folder, s.name)
}

// maxBaseRecords bounds the records that releasedServices reads in one tree.
const maxBaseRecords = 64

// releasedServices gives the service of each folder of the commit whose .stego/state.yaml records a release. A record
// before format version 2 holds no name, so the service.yaml beside it gives the name. A record that cannot be read
// counts as one, with no name, and so does a .stego that is no folder, such as a symbolic link to one.
func releasedServices(commit string) ([]releasedService, error) {
	listing, err := compatGit("ls-tree", "-r", "-z", "--name-only", "--full-tree", commit)
	if err != nil {
		return nil, err
	}
	var services []releasedService
	read := 0
	for _, name := range strings.Split(strings.TrimSuffix(string(listing), "\x00"), "\x00") {
		if name == ".stego" || strings.HasSuffix(name, "/.stego") {
			services = append(services, releasedService{folder: strings.TrimSuffix(strings.TrimSuffix(name, ".stego"), "/")})
			continue
		}
		if name != ".stego/state.yaml" && !strings.HasSuffix(name, "/.stego/state.yaml") {
			continue
		}
		if read++; read > maxBaseRecords {
			return nil, fmt.Errorf("the commit holds more than %d records", maxBaseRecords)
		}
		data, found, err := readBaseFile(commit, name)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		service, released, err := compiler.RecordedRelease(data, name)
		if err == nil && !released {
			continue
		}
		folder := strings.TrimSuffix(strings.TrimSuffix(name, ".stego/state.yaml"), "/")
		if err == nil && service == "" {
			if service, _, err = serviceNameAt(commit, folder); err != nil {
				return nil, err
			}
		}
		services = append(services, releasedService{folder: folder, name: service, at: []string{commit}})
	}
	return services, nil
}

// compatGit runs one git command in the working folder with a time limit and gives its standard output. Git gets
// no GIT_ variable of the environment, so the caller's environment cannot point it at another repository or object
// store, and it follows no replace ref and fetches no missing object.
func compatGit(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), compatGitTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, "git", args...)
	var stdout, stderr bytes.Buffer
	var env []string
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "GIT_") {
			env = append(env, variable)
		}
	}
	env = append(env, "GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1", "GIT_NO_LAZY_FETCH=1", "LC_ALL=C")
	command.Stdout, command.Stderr, command.Env = &stdout, &stderr, env
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// defaultBaseRef gives the full name of the repository's default branch, which plan and apply check against when
// the author names no base (ST-GEN-UC12-R05): the branch that refs/remotes/origin/HEAD names, else a local main,
// else a local master. With no Git repository, or none of these, there is no base, and found is false. A symbolic
// ref that names anything but a branch of origin is refused, so that a crafted origin/HEAD cannot point the check at
// a tag, a note or a ref outside the remote.
func defaultBaseRef() (ref string, found bool, err error) {
	if _, err := compatGit("rev-parse", "--is-inside-work-tree"); err != nil {
		// Only git's own answer that the folder is in no repository means no repository; every other failure, such
		// as a repository of another owner or no git at all, fails rather than skip the check.
		if strings.Contains(err.Error(), "not a git repository") && !gitEntryAbove() {
			return "", false, nil
		}
		return "", false, fmt.Errorf("git cannot read the repository of the service folder, so the base check cannot run: %w", err)
	}
	if target, err := compatGit("symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"); err == nil {
		name := strings.TrimSpace(string(target))
		if !strings.HasPrefix(name, "refs/remotes/origin/") || name == "refs/remotes/origin/HEAD" {
			return "", false, fmt.Errorf("refs/remotes/origin/HEAD names %q, which is no branch of origin; set it with git remote set-head origin --auto, or name the base with --base", name)
		}
		if _, err := compatGit("check-ref-format", name); err != nil {
			return "", false, fmt.Errorf("refs/remotes/origin/HEAD names %q, which is not a valid ref name; name the base with --base", name)
		}
		if _, err := compatGit("rev-parse", "--verify", "--quiet", "--end-of-options", name+"^{commit}"); err != nil {
			return "", false, fmt.Errorf("refs/remotes/origin/HEAD names %s, which names no commit; fetch origin, or name the base with --base", name)
		}
		return name, true, nil
	}
	for _, name := range []string{"refs/heads/main", "refs/heads/master"} {
		if _, err := compatGit("rev-parse", "--verify", "--quiet", "--end-of-options", name+"^{commit}"); err == nil {
			return name, true, nil
		}
	}
	if empty, err := noCommit(); err != nil {
		return "", false, err
	} else if empty {
		return "", false, errNoCommit
	}
	return "", false, errNoDefaultBranch
}

// errNoDefaultBranch is the answer of defaultBaseRef for a repository that has commits and no default branch: no
// refs/remotes/origin/HEAD and no branch main or master, as in a checkout of one commit.
var errNoDefaultBranch = errors.New("the repository of the service folder has no default branch: refs/remotes/origin/HEAD is not set and there is no branch main or master; name the base with --base")

// errNoCommit is the answer of defaultBaseRef for a repository with no commit, whose default branch is not born: it
// holds no base, so no record of a release.
var errNoCommit = errors.New("the repository of the service folder has no commit")

// noCommit tells whether the repository of the working folder is a new repository before its first commit: HEAD
// names no commit (its branch is not born), no ref exists, and the repository is not shallow. A checkout by commit,
// such as git fetch <url> <ref> and git checkout FETCH_HEAD, has a commit at HEAD and no ref, so "no ref" alone is
// not "no commit": such a checkout has a base that the check cannot find, and it is refused rather than taken as a
// first release (finding H1 of the security review of PR 318). Also, HEAD can be unborn with no ref while the object
// store holds the commits of a fetch, as after git fetch <url> <ref> and git checkout FETCH_HEAD -- ., git restore
// --source=FETCH_HEAD, git read-tree -u FETCH_HEAD, or an orphan branch with the other branches deleted: a
// repository whose object store holds a commit, or that has a FETCH_HEAD, is not a new repository (the medium
// finding of round 2 of that review).
func noCommit() (bool, error) {
	if _, err := compatGit("rev-parse", "--verify", "--quiet", "HEAD^{commit}"); err == nil {
		return false, nil
	}
	refs, err := compatGit("for-each-ref", "--count=1", "--format=%(refname)")
	if err != nil {
		return false, fmt.Errorf("git cannot read the refs of the repository of the service folder, so the base check cannot run: %w", err)
	}
	if len(bytes.TrimSpace(refs)) != 0 {
		return false, nil
	}
	shallow, err := compatGit("rev-parse", "--is-shallow-repository")
	if err != nil {
		return false, fmt.Errorf("git cannot tell whether the repository of the service folder is shallow, so the base check cannot run: %w", err)
	}
	if strings.TrimSpace(string(shallow)) != "false" {
		return false, nil
	}
	fetchHead, err := compatGit("rev-parse", "--git-path", "FETCH_HEAD")
	if err != nil {
		return false, fmt.Errorf("git cannot name the FETCH_HEAD of the repository of the service folder, so the base check cannot run: %w", err)
	}
	if _, err := os.Lstat(strings.TrimSpace(string(fetchHead))); err == nil || !errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	types, err := compatGit("cat-file", "--batch-all-objects", "--unordered", "--batch-check=%(objecttype)")
	if err != nil {
		return false, fmt.Errorf("git cannot list the objects of the repository of the service folder, so the base check cannot run: %w", err)
	}
	for _, objectType := range strings.Split(string(types), "\n") {
		if objectType == "commit" {
			return false, nil
		}
	}
	return true, nil
}

// gitEntryAbove tells whether a .git entry exists in the working folder or in a folder above it, up to the root. A
// .git that git cannot read, such as the link of a worktree that was removed, is a broken repository, not the
// absence of one, so the check fails rather than skip.
func gitEntryAbove() bool {
	logical, err := os.Getwd()
	if err != nil {
		return true
	}
	// git walks the physical path, and the working folder can be a symbolic link, so both paths are walked.
	physical, err := filepath.EvalSymlinks(logical)
	if err != nil {
		return true
	}
	return gitEntryOnPath(logical) || gitEntryOnPath(physical)
}

// gitEntryOnPath tells whether a .git entry exists in the folder or in a folder above it, up to the root.
func gitEntryOnPath(folder string) bool {
	for {
		if _, err := os.Lstat(filepath.Join(folder, ".git")); err == nil || !errors.Is(err, os.ErrNotExist) {
			return true
		}
		parent := filepath.Dir(folder)
		if parent == folder {
			return false
		}
		folder = parent
	}
}

// baseGate is what plan and apply learn from the check against the base before they plan: the base they took, and
// the add steps that apply writes into the declaration (ST-GEN-UC12-R06).
type baseGate struct {
	ref     string
	checked bool
	// base is the declaration and the record at the base, which the check of the bodies of the released
	// migrations reads after the plan (ST-GEN-INV38).
	base  compiler.BaseSource
	steps []types.SchemaChange
	data  []byte
	// head is the declaration as plan and apply read it, and newSteps the positions, from 1, of the steps of its
	// schema history that the base does not hold (ST-GEN-UC12-R01).
	head     *types.ServiceDeclaration
	newSteps []int
}

// baseRemedy gives what the author does about the faults of the base check: declare the schema changes that it names
// when a fault names one, or else correct each fault as its text says, as a base that was changed without stego apply
// needs no schema change (walkthrough 7, rank 3). A base whose declaration is not the one its record names is often
// a branch that holds a declaration committed before apply, while the version that runs is a release tag: the remedy
// then also names --base <release tag> (walkthrough 8 and 9, rank 3).
func baseRemedy(check compiler.BaseCheck) string {
	record, declare, drop := false, false, false
	for _, fault := range check.Faults {
		declare = declare || len(fault.Declare) > 0
		drop = drop || slices.ContainsFunc(fault.Declare, func(c compiler.SuggestedChange) bool { return c.Kind == "drop" })
		record = record || fault.Rule == compiler.BaseRecordRule
	}
	if drop {
		return "declare the schema changes that it names, but a drop only when its stored values can go, because its contract step deletes them for good; for a field or an entity that only has a new name, do what the fault says of the name"
	}
	if declare {
		return "declare the schema changes that it names"
	}
	if record {
		return fmt.Sprintf("correct each fault as its text says; or, if the version that runs is a release tag and not %s, name that tag with --base <release tag>", check.BaseRef)
	}
	return "correct each fault as its text says"
}

// checkBaseBeforePlan runs the check against the base for plan and apply (ST-GEN-UC12-R05): against the ref the
// author names, or the default branch. It reads service.yaml in the working folder, adds the missing add steps to
// it in memory, and refuses, with the faults, a declaration that the check refuses then. It writes nothing.
func checkBaseBeforePlan(named string, stdout io.Writer) (baseGate, error) {
	gate := baseGate{ref: named}
	if named == "" {
		ref, found, err := defaultBaseRef()
		if errors.Is(err, errNoCommit) {
			if err := firstRelease(stdout); err != nil {
				return gate, err
			}
			return gate, refuseUncheckedSeal()
		}
		if err != nil {
			return gate, err
		}
		if !found {
			fmt.Fprintln(stdout, "No base check: the service folder is in no Git repository, and --base names no base.")
			return gate, refuseUncheckedSeal()
		}
		gate.ref = ref
	} else if strings.HasPrefix(named, "-") {
		return gate, fmt.Errorf("the base ref %q starts with -, which git reads as an option", named)
	}
	base, err := readBase(gate.ref)
	if err == nil {
		err = refuseMovedService(base)
	}
	if err != nil {
		return gate, err
	}
	data, err := parser.ReadDocument("service.yaml")
	if err != nil {
		return gate, err
	}
	head, err := parser.ParseServiceDeclarationFromBytes(data, "service.yaml")
	if err != nil {
		return gate, err
	}
	steps, err := compiler.MissingAddSteps(base, head)
	if err != nil {
		return gate, err
	}
	stepped := compiler.WithSchemaSteps(head, steps)
	check, err := compiler.CheckBase(base, stepped)
	if err != nil {
		return gate, err
	}
	if err := relateFaults(&check, base, stepped); err != nil {
		return gate, err
	}
	gate.checked = true
	gate.base = base
	if check.HasFaults() {
		fmt.Fprint(stdout, formatBaseCheck(check))
		return gate, fmt.Errorf("the check against the base ref %s refuses the declaration, so nothing is written: %s", gate.ref, baseRemedy(check))
	}
	if check.Released {
		fmt.Fprintf(stdout, "Base: %s at commit %s; the declaration can run beside it.\n", gate.ref, base.Commit)
		fmt.Fprint(stdout, formatWarnings(check.Warnings))
	} else {
		fmt.Fprintf(stdout, "Base: %s at commit %s holds no record, so no release has run, and any stored shape is accepted.\n", gate.ref, base.Commit)
		if err := refuseUncheckedSeal(); err != nil {
			return gate, err
		}
	}
	fmt.Fprint(stdout, formatRenamed(check))
	if len(steps) > 0 {
		gate.steps = steps
		if gate.data, err = compiler.AppendSchemaSteps(data, steps); err != nil {
			return gate, err
		}
	}
	gate.head = head
	if gate.newSteps, err = compiler.NewSchemaSteps(base, head); err != nil {
		return gate, err
	}
	return gate, nil
}

// refuseUncheckedSeal refuses plan and apply with no check against the base of a release when the declaration in the
// working folder declares a seal whose contract step it does not declare: a seal moves rows that a release before
// wrote, and only the check against the record of that release refuses a seal over a release whose processes do not
// report themselves, whose writes the contract would drop (security re-review of PR #443, N1).
func refuseUncheckedSeal() error {
	data, err := parser.ReadDocument("service.yaml")
	if err != nil {
		return err
	}
	head, err := parser.ParseServiceDeclarationFromBytes(data, "service.yaml")
	if err != nil {
		return err
	}
	contracted := map[string]bool{}
	for _, step := range head.SchemaHistory {
		if step.Phase == "contract" {
			contracted[step.Change] = true
		}
	}
	for _, change := range head.SchemaChanges {
		if change.Kind == "seal" && !contracted[change.ID] {
			return fmt.Errorf("the declaration has the open seal %s, which moves rows that a release before wrote, and no check against the record of that release ran: give --base <release tag or commit of the release that runs now>", change.ID)
		}
	}
	return nil
}

// firstRelease lets plan and apply go on with no base check in a repository with no commit, when the service has no
// record of a release: no release of the service has run, so any stored shape is accepted (ST-GEN-UC14-R02,
// decision on finding G1 of the walkthrough re-run, 2026-11-14). When the service has a record, a release may have
// run, and the base check cannot be skipped: the author commits the service first.
func firstRelease(stdout io.Writer) error {
	state, err := compiler.LoadState(".stego/state.yaml")
	if err != nil {
		return err
	}
	if state.LastApplied != nil {
		return fmt.Errorf("the repository of the service folder has no commit, and the service has a record, so a release of it may have run: commit the service folder with its record, or name the base with --base")
	}
	fmt.Fprintln(stdout, "No base check: the repository has no commit and the service has no record, so this is the first release. Commit the service folder with its record before the next release.")
	return nil
}

// printNewSchemaSteps lists each schema step of the declaration that the base does not hold, with its change, its
// kind, its phase, and the migration, the trigger and the backfill that it adds (ST-GEN-UC12-R01). The migration is
// the file of the plan that holds the step's SQL. An add adds no trigger and no backfill; a retype at expand adds the
// sync trigger and the backfill, which the migration job runs under its lease before the rollout (decision on finding
// F5 of the schema-change research, owner, 2026-11-13).
func printNewSchemaSteps(stdout io.Writer, gate baseGate, plan *compiler.Plan) {
	if gate.head == nil || len(gate.newSteps) == 0 {
		return
	}
	kinds := map[string]types.SchemaChange{}
	for _, change := range gate.head.SchemaChanges {
		kinds[change.ID] = change
	}
	fmt.Fprintln(stdout, "\nNew schema steps:")
	for _, position := range gate.newSteps {
		step := gate.head.SchemaHistory[position-1]
		change := kinds[step.Change]
		target := change.Entity
		if change.Field != "" {
			target += "." + change.Field
		}
		migration := "none"
		name := postgresadapter.StepMigrationName(position, step.Change, step.Phase)
		if plan != nil {
			for _, file := range plan.Files {
				if strings.HasSuffix(file.Path, "/migrations/"+name+".sql") {
					migration = file.Path
				}
			}
		}
		trigger, backfill := postgresadapter.StepTrigger(change, step.Phase), postgresadapter.StepBackfill(change, step.Phase)
		if trigger == "" {
			trigger = "none"
		}
		switch {
		case change.Kind == "seal" && step.Phase == "expand":
			// The seal job of the controller seals the rows, as the runtime role with the key ring (ST-SUP-RP10-LC50).
			backfill = "the seal job of the controller under the lease " + postgresadapter.BackfillLease(change.ID)
		case change.Kind == "relate":
			// The relate job of the controller gives each row the tuple of the relation (decision ST-SUP-Q212 (a)).
			target += "#" + change.Relation
			backfill = "the relate job of the controller under the lease " + postgresadapter.BackfillLease(change.ID)
		case backfill == "":
			backfill = "none"
		default:
			backfill = "in the migration job under the lease " + backfill
		}
		fmt.Fprintf(stdout, "  %d. %s: %s %s at %s; migration %s; trigger %s; backfill %s\n", position, step.Change, change.Kind, target, step.Phase, migration, trigger, backfill)
	}
}

// printOpenSeals warns of each seal whose expand step the base holds and whose contract step the head does not
// declare: the clear column holds the secret, in the table, the WAL and each backup, until the contract step, so the
// contract belongs in the next release (security review of PR #443, L2).
func printOpenSeals(stdout io.Writer, gate baseGate) {
	if gate.head == nil {
		return
	}
	isNew := map[int]bool{}
	for _, position := range gate.newSteps {
		isNew[position] = true
	}
	kinds := map[string]string{}
	for _, change := range gate.head.SchemaChanges {
		kinds[change.ID] = change.Kind
	}
	expanded, contracted := map[string]bool{}, map[string]bool{}
	for i, step := range gate.head.SchemaHistory {
		if kinds[step.Change] != "seal" {
			continue
		}
		switch {
		case step.Phase == "contract":
			contracted[step.Change] = true
		case !isNew[i+1]:
			expanded[step.Change] = true
		}
	}
	for _, step := range gate.head.SchemaHistory {
		if expanded[step.Change] && !contracted[step.Change] {
			fmt.Fprintf(stdout, "warning: the seal %s is open since a release before: its clear column still holds the secret in the table, the WAL and each backup; declare its contract step in this release when the seal job has completed a pass\n", step.Change)
			delete(expanded, step.Change)
		}
	}
}

// printSchemaSteps names each add step that apply writes, or wrote, into the declaration.
func printSchemaSteps(stdout io.Writer, verb string, steps []types.SchemaChange) {
	for _, step := range steps {
		target := step.Entity
		if step.Field != "" {
			target += "." + step.Field
		}
		fmt.Fprintf(stdout, "%s schema step %s: add %s at expand\n", verb, step.ID, target)
	}
}

// plannedMigrateFiles gives the content of each generated migrate.go of the adapter that the plan writes, by its path
// in the output folder, from which the check of a changed body reads the earlier digests that the head registers
// (ST-GEN-INV38, ST-SUP-RC01-OC51).
func plannedMigrateFiles(plan *compiler.Plan) map[string][]byte {
	files := map[string][]byte{}
	for _, file := range plan.GeneratedFiles {
		if path.Base(file.Path) == postgresadapter.MigrateFile {
			files[file.Path] = file.Bytes()
		}
	}
	return files
}

// recordedMigrateFiles gives the content of each generated migrate.go of the adapter in the out folder that the
// record of the head lists, by its path in the output folder, and only when the file holds the digest that the record
// lists: compat generates nothing, so a file that apply did not write gives no earlier digest (ST-GEN-INV38).
func recordedMigrateFiles(recorded map[string]string) map[string][]byte {
	files := map[string][]byte{}
	for name, digest := range recorded {
		if path.Base(name) != postgresadapter.MigrateFile {
			continue
		}
		content, err := os.ReadFile(filepath.Join("out", filepath.FromSlash(name)))
		if err == nil && compiler.HashBytes(content) == digest {
			files[name] = content
		}
	}
	return files
}

// warnUngenerated warns on stderr when a generated migrate.go of the adapter in the out folder, or its digest in the
// record of the head, is not what a new generation of the head gives (security review of PR #476, L1). compat checks
// the committed files, which an author can change by hand together with their digests, so the gate of ST-GEN-INV38
// in CI is stego plan --base, which generates the head again. The warning changes no fault and no exit status. When
// the head does not generate here, such as with no registry, compat says that it did not compare.
func warnUngenerated(ref string, recorded map[string]string, generated headGeneration, stderr io.Writer) {
	if generated.plan == nil {
		fmt.Fprintf(stderr, "note: compat did not generate the head (cause: %s), so it did not compare the committed migrate.go with a new generation; run stego plan --base %s, which generates it and holds ST-GEN-INV38, to see the cause.\n", generated.cause, ref)
		return
	}
	var differ []string
	for name, content := range plannedMigrateFiles(generated.plan) {
		committed, err := os.ReadFile(filepath.Join(generated.outDir, filepath.FromSlash(name)))
		if err != nil || !bytes.Equal(committed, content) || recorded[name] != compiler.HashBytes(content) {
			differ = append(differ, "out/"+name)
		}
	}
	if len(differ) == 0 {
		return
	}
	sort.Strings(differ)
	fmt.Fprintf(stderr, "warning: %s, or its digest in .stego/state.yaml, is not what a new generation of the head gives, and compat checks the committed files. Run stego apply and commit what it writes. In CI, stego plan --base %s is the gate of ST-GEN-INV38, as it generates the head again.\n", strings.Join(differ, ", "), ref)
}

// refuseChangedBodies refuses a plan whose generated SQL file of a ledgered migration that the record at the base
// lists has another digest than that record lists (ST-GEN-INV38), for plan and apply before anything is written. A
// gate that checked no base refuses nothing.
func refuseChangedBodies(gate baseGate, plan *compiler.Plan, stdout io.Writer) error {
	if !gate.checked || plan == nil || plan.NewState == nil || plan.NewState.LastApplied == nil {
		return nil
	}
	faults, err := compiler.MigrationBodyFaults(gate.base, plan.NewState.LastApplied.Files, plannedMigrateFiles(plan))
	if err != nil || len(faults) == 0 {
		return err
	}
	fmt.Fprint(stdout, formatBaseCheck(compiler.BaseCheck{BaseRef: gate.ref, BaseCommit: gate.base.Commit, Released: true, Faults: faults}))
	return fmt.Errorf("the check against the base ref %s refuses the changed body of %d released migration(s), so nothing is written: keep each body, and bring the change in a new schema step", gate.ref, len(faults))
}
