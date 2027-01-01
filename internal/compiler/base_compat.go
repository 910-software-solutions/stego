package compiler

import (
	"bytes"
	"fmt"
	"maps"
	pathpkg "path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
	"golang.org/x/mod/semver"
)

// BaseCompatRule is the rule that a fault of the base check names when the head changes a table of the base other
// than by a declared schema change (ST-GEN-INV33).
const BaseCompatRule = "ST-GEN-INV33"

// BaseRecordRule is the rule that a fault names when the declaration at the base ref is not the declaration that
// the record at that ref names (ST-GEN-UC14-R01).
const BaseRecordRule = "ST-GEN-UC14-R01"

// BaseSource is what the check reads at the base ref: the ref as the author or the change gate names it, the
// commit it resolves to, and the bytes of the declaration and of the record there. A nil Record means that the
// base ref holds no record, so no release of the service has run.
type BaseSource struct {
	Ref         string
	Commit      string
	Declaration []byte
	Record      []byte
	// Schema is the .zed schema that the base declaration binds, at its schema path in the service folder of the
	// base, or nil when the base binds none or the commit does not hold it. RelateFaults reads it.
	Schema []byte
	// Manifest is the generated schema manifest of the base (BaseManifestFile), or nil when the commit does not hold
	// it. CheckBase reads in it which declared invariants the release of the base gave the database.
	Manifest []byte
}

// Read reads the declaration of the base. The release that applied the base took it, so a field that this release has no
// more is no fault of it: each check compares what both know.
func (b BaseSource) Read() (*types.ServiceDeclaration, error) {
	declared, _, err := parser.ReadServiceDeclaration(b.Declaration, "service.yaml at "+b.Ref)
	return declared, err
}

// BaseManifestFile is the path of the generated schema manifest in the generated output of a service.
const BaseManifestFile = "internal/storage/schema_manifest.go"

// BaseCheck is the result of the check against the base (ST-GEN-QRY04): the base it took as the version that runs
// now, and every fault, in a fixed order. No fault means that the head can run beside the base.
type BaseCheck struct {
	BaseRef    string `json:"base_ref"`
	BaseCommit string `json:"base_commit"`
	// Released tells whether the base holds a record, so that a release of it may run. With no record the check
	// accepts any stored shape.
	Released bool        `json:"base_released"`
	Faults   []BaseFault `json:"faults"`
	// Renamed is each thing of the head whose name is not its ID, so that the author sees whose stored values each new
	// name shows (ST-GEN-INV44).
	Renamed []RenamedThing `json:"renamed,omitempty"`
	// Warnings are what the author must know about a head that the check does not refuse for it (ST-GEN-UC14-R06).
	Warnings []BaseWarning `json:"warnings,omitempty"`
}

// RenamedThing is the service, an entity, a field of one, or another named part (types.Part), whose name is not its ID,
// by the names that the author wrote. Kind and Name are those of a part, and Of the ledger or the destination it is of.
type RenamedThing struct {
	Service string `json:"service,omitempty"`
	Entity  string `json:"entity,omitempty"`
	Field   string `json:"field,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Name    string `json:"name,omitempty"`
	Of      string `json:"of,omitempty"`
	ID      string `json:"id"`
}

// String tells whose stored values the name shows, such as "Customer.surname shows the stored values of last_name".
func (r RenamedThing) String() string {
	if r.Service != "" {
		return fmt.Sprintf("the service %s has the id %s, and keeps the permissions, the events and the addresses of it", r.Service, r.ID)
	}
	if r.Name != "" {
		name := r.Name
		if r.Of != "" {
			name += " of " + r.Of
		}
		return fmt.Sprintf("the %s %s has the id %s, and goes on in its place: %s", r.Kind, name, r.ID, partHolds(r.Kind))
	}
	name := r.Entity
	if r.Field != "" {
		name += "." + r.Field
	}
	return fmt.Sprintf("%s has the id %s, and shows the values stored for it", name, r.ID)
}

// BaseFault is one fault of the head against the base. It names the entity, the field, the rule that the change
// breaks, and the schema change and phase that make the change safe, so that an agent can correct it in one
// attempt (ST-GEN-UC14-R03, ST-BO05).
type BaseFault struct {
	Rule    string `json:"rule"`
	Entity  string `json:"entity,omitempty"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
	// Declare is each schema change that makes the change safe, with its phase; it is empty for a fault that no
	// schema change corrects.
	Declare []SuggestedChange `json:"declare,omitempty"`
}

// SuggestedChange is a schema change that a fault asks the author to declare: its ID, its kind, its entity and
// field, the values its kind needs, and the phase of the step to put at the end of the schema history.
type SuggestedChange struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Entity string `json:"entity"`
	Field  string `json:"field,omitempty"`
	From   string `json:"from,omitempty"`
	Needs  string `json:"needs,omitempty"`
	Phase  string `json:"phase"`
}

// String gives the change as a sentence part, such as retype note-size-retype (Note.size from string) at expand.
func (c SuggestedChange) String() string {
	target := c.Entity
	if c.Field != "" {
		target += "." + c.Field
	}
	text := fmt.Sprintf("%s %s (%s", c.Kind, c.ID, target)
	if c.From != "" {
		text += " from " + c.From
	}
	text += ")"
	if c.Needs != "" {
		text += " with " + c.Needs
	}
	text += " at " + c.Phase
	if c.Kind == "drop" {
		// The author can copy this line and not read the message, so the line itself tells the loss.
		text += ", only when the stored values can go: " + dropLoss
	}
	return text
}

// dropLoss tells what a drop does to the values, for each fault that names a drop: an author who gave a thing a new
// name and declares the drop loses them.
const dropLoss = "the contract step of a drop deletes them for good"

// copyFirst is the end of a fault whose remedy is a new field in the place of an old one.
const copyFirst = "copy the values that you need to the new field before the contract step of the drop, which deletes the old ones for good"

// RecordedRelease tells whether the bytes of a record name a release of its service, an apply that wrote it, and gives
// the service name that the record holds, which is empty in a record before format version 2.
func RecordedRelease(data []byte, name string) (service string, released bool, err error) {
	state, err := decodeState(data, name)
	if err != nil {
		return "", false, err
	}
	if state.LastApplied == nil {
		return "", false, nil
	}
	return state.LastApplied.ServiceName, true, nil
}

// HasFaults tells whether the check refused the head.
func (c BaseCheck) HasFaults() bool { return len(c.Faults) > 0 }

// CheckBase compares the head declaration with the declaration and the record at the base ref (ST-GEN-QRY04). With
// no record at the base it accepts any stored shape, because no release has run (ST-GEN-UC14-R02). It refuses a
// base declaration whose digest is not the declaration digest of the record (ST-GEN-UC14-R01), and otherwise gives
// the faults of ST-GEN-INV33. It writes nothing.
func CheckBase(base BaseSource, head *types.ServiceDeclaration) (BaseCheck, error) {
	check := BaseCheck{BaseRef: base.Ref, BaseCommit: base.Commit, Faults: []BaseFault{}}
	for _, r := range head.Renamed() {
		thing := RenamedThing{Service: r.Service, Entity: r.Entity, Field: r.Field, ID: r.ID}
		if r.Part != nil {
			thing.Kind, thing.Name, thing.Of = r.Part.Kind, r.Part.Name, r.Part.Where
		}
		check.Renamed = append(check.Renamed, thing)
	}
	if base.Record == nil {
		return check, nil
	}
	state, err := decodeState(base.Record, ".stego/state.yaml at "+base.Ref)
	if err != nil {
		return check, err
	}
	if state.LastApplied == nil {
		return check, nil
	}
	check.Released = true
	if base.Declaration == nil {
		check.Faults = append(check.Faults, BaseFault{Rule: BaseRecordRule, Message: fmt.Sprintf("the base ref %s (commit %s) holds a record and no service.yaml; the record names the declaration digest %s", base.Ref, base.Commit, state.LastApplied.ServiceHash)})
		return check, nil
	}
	if digest := HashBytes(base.Declaration); digest != state.LastApplied.ServiceHash {
		check.Faults = append(check.Faults, BaseFault{Rule: BaseRecordRule, Message: fmt.Sprintf("the declaration at the base ref %s (commit %s) has the digest %s, and the record there names the declaration digest %s; the base was changed without stego apply, so it is not the version that runs. Run stego apply on the base and commit the record", base.Ref, base.Commit, digest, state.LastApplied.ServiceHash)})
		return check, nil
	}
	declaration, err := base.Read()
	if err != nil {
		return check, err
	}
	declared := declaration
	check.Warnings = append(oldCopyWarnings(declared, head), untrashWarnings(declared, head)...)
	if LongTextIndexed(state.LastApplied) {
		// The generator of the base gave a search index to each public string field of a listed entity, also to one
		// whose max_length is over 500 (decision ST-DECL-Q50): its stored shape keeps that index, which a relax with
		// the item searchable drops (ST-GEN-INV40).
		declaration = withLongTextIndexes(declaration)
	}
	if ClearSecrets(state.LastApplied) {
		// The base declares a secret field that its generator stored in clear (walkthrough 13, W13-B1): its stored
		// shape is the field in clear, which a seal from secret moves (ST-SUP-RC01-OC49, ST-DECL-INV102).
		declaration = withClearSecrets(declaration)
	}
	declaration, unheld := withoutUnheldInvariants(state.LastApplied, base.Manifest, declaration)
	faults := validateBaseSchema(state.LastApplied, declaration, head)
	faults = withUnheldCause(faults, unheld)
	for i := range faults {
		for j, change := range faults[i].Declare {
			if field, ok := findStoredField(declared, change.Entity, change.Field); ok && change.Kind == "seal" && field.Secret() {
				faults[i].Declare[j].Needs = "from: secret, because the generator of the base stored the secret field in clear"
			}
		}
	}
	check.Faults = append(check.Faults, faults...)
	check.Faults = append(check.Faults, ledgerVersionFaults(state.LastApplied, declaration, head)...)
	check.Faults = append(check.Faults, syncRuntimeFaults(state.LastApplied, declaration, head)...)
	check.Faults = append(check.Faults, relaxRuntimeFaults(state.LastApplied, declaration, head)...)
	check.Faults = append(check.Faults, uniqueRuntimeFaults(state.LastApplied, declaration, head)...)
	check.Faults = append(check.Faults, indexRuntimeFaults(state.LastApplied, declaration, head)...)
	check.Faults = append(check.Faults, marksRuntimeFaults(state.LastApplied, declaration, head, "v"+MarksRuntimeVersion)...)
	check.Faults = append(check.Faults, sealRuntimeFaults(state.LastApplied, declaration, head)...)
	check.Faults = append(check.Faults, sealContractFaults(state.LastApplied, declaration, head)...)
	check.Faults = append(check.Faults, sealTogetherFaults(declaration, head)...)
	check.Faults = append(check.Faults, longKeyFaults(declared, head)...)
	check.Faults = append(check.Faults, keyBytesFaults(declared, head)...)
	return check, nil
}

// withoutUnheldInvariants gives a copy of the base declaration without each invariant that its release left out of the
// database, and those invariants. The archetype versions from 3.306.0 (rest-crud) to the one with the repair wrote a
// declared invariant to no migration and to no schema manifest, and gave no message, so the stored shape of such a
// release does not hold it. The schema manifest of the release tells it: it has an entry for each index and each trigger
// that the database holds. A manifest that the commit does not hold, or whose digest the record does not list, tells
// nothing, and the declaration stays as it is. An invariant that a unique change names stays too: the generator knows
// when its index is not there yet (ST-SUP-RC01-OC35).
func withoutUnheldInvariants(applied *AppliedState, manifest []byte, service *types.ServiceDeclaration) (*types.ServiceDeclaration, []types.DeclaredInvariant) {
	if len(service.Invariants) == 0 || manifest == nil || applied.Files[BaseManifestFile] != HashBytes(manifest) {
		return service, nil
	}
	out := *service
	out.Invariants = nil
	var unheld []types.DeclaredInvariant
	for _, invariant := range service.Invariants {
		stepped := slices.ContainsFunc(service.SchemaChanges, func(c types.SchemaChange) bool {
			return c.Kind == "unique" && c.Field == invariant.Name
		})
		entry := "{Name: " + strconv.Quote(invariant.Name) + ", "
		if stepped || bytes.Contains(manifest, []byte(entry+"Columns: ")) || bytes.Contains(manifest, []byte(entry+"Timing: ")) {
			out.Invariants = append(out.Invariants, invariant)
			continue
		}
		unheld = append(unheld, invariant)
	}
	return &out, unheld
}

// withUnheldCause adds to each fault that names an invariant that the release of the base left out of the database
// (withoutUnheldInvariants) why the base declares it and does not hold it: the table can hold rows that break it.
func withUnheldCause(faults []BaseFault, unheld []types.DeclaredInvariant) []BaseFault {
	for _, invariant := range unheld {
		remove := ""
		if invariant.Kind != "unique" {
			remove = "; no schema change builds it on a table with rows, so remove it from the declaration"
		}
		for i, fault := range faults {
			if fault.Field == invariant.Name || strings.Contains(fault.Message, " "+invariant.Name+" ") {
				faults[i].Message += fmt.Sprintf(". The base declares %s too, but its release left it out of the database with no message, so the table can hold rows that break it: find and correct them first (docs/schema-changes.md, An invariant that an earlier release left out)%s", invariant.Name, remove)
			}
		}
	}
	return faults
}

// longKeyFaults gives a fault for each long text field of the base that is in a unique index or in the index of a
// list filter (declaration.LongKeyUses) and that the head keeps so: stego validate refuses the head for it, and this
// fault tells that a release with it runs now, so the field cannot only lose its key. The write of a value of more
// than about 2700 bytes fails at the index there (security review of PR #22, sec-22 L1).
func longKeyFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	for _, entity := range base.Entities {
		at := slices.IndexFunc(head.Entities, func(e types.Entity) bool { return e.Name == entity.Name })
		if at < 0 {
			continue
		}
		for _, field := range entity.Fields {
			uses := declaration.LongKeyUses(base, entity, field)
			if len(uses) == 0 {
				continue
			}
			now := slices.IndexFunc(head.Entities[at].Fields, func(f types.Field) bool { return f.Name == field.Name })
			if now < 0 || len(declaration.LongKeyUses(head, head.Entities[at], head.Entities[at].Fields[now])) == 0 {
				continue
			}
			faults = append(faults, BaseFault{Rule: LongKeyRule, Entity: entity.Name, Field: field.Name, Message: fmt.Sprintf("the base runs %s.%s as %s with a max_length of %d, so the write of a value of more than about 2700 bytes in UTF-8 fails at its index; stego validate now refuses such a field. Add a new field with a max_length of at most %d in its place, and drop this field with a schema change of kind drop; %s",
				entity.Name, field.Name, strings.Join(uses, " and "), *field.MaxLength, types.SearchIndexBytes/types.UTF8Bytes, copyFirst)})
		}
	}
	return faults
}

// LongKeyRule is the rule that a fault of longKeyFaults names.
const LongKeyRule = "ST-GEN-INV42"

// keyBytesFaults gives a fault for each unique index and each upsert key of the base that ST-DECL-INV112 refuses
// (declaration.OversizedKeys) and that the head keeps as a refused key of the same fields: stego validate refuses
// the head for it, and this fault tells that a release with it runs now, so the write of long values can fail at its
// index there (ST-GEN-INV43; decision ST-DECL-Q52 (a)). A head that drops the key, makes its fields fit or drops the
// entity gets no such fault.
func keyBytesFaults(base, head *types.ServiceDeclaration) []BaseFault {
	kept := map[string]bool{}
	for _, key := range declaration.OversizedKeys(head) {
		kept[key.Entity+"\x00"+strings.Join(key.Fields, "\x00")] = true
	}
	var faults []BaseFault
	for _, key := range declaration.OversizedKeys(base) {
		if !kept[key.Entity+"\x00"+strings.Join(key.Fields, "\x00")] {
			continue
		}
		what := fmt.Sprintf("can hold %d bytes, more than the %d bytes of an index entry, so the write of long values fails at its unique index", key.Bytes, types.SearchIndexBytes)
		if len(key.Unbounded) > 0 {
			what = "holds " + strings.Join(key.Unbounded, " and ") + ", whose values have no bound, so the write of a long value fails at its unique index"
		}
		faults = append(faults, BaseFault{Rule: KeyBytesRule, Entity: key.Entity, Field: key.Fields[0], Message: fmt.Sprintf("the base runs %s of the entity %s, which %s; stego validate now refuses such a key. Add new fields that fit in its place, and drop the fields that do not with a schema change of kind drop; copy the values that you need to the new fields before the contract step of the drop, which deletes the old ones for good",
			key.Describe, key.Entity, what)})
	}
	return faults
}

// KeyBytesRule is the rule that a fault of keyBytesFaults names.
const KeyBytesRule = "ST-GEN-INV43"

// SecretStorageVersion is the first postgres-adapter version that stores a secret field sealed or hashed, as the
// introduced_in of ST-SUP-RC01-OC48 names it; SecretRuntimeVersion is the first runtime library version that seals
// it (decision ST-DECL-Q44). An adapter before it stored a field that its declaration named secret in clear.
const (
	SecretStorageVersion = "6.13.0"
	SecretRuntimeVersion = "v0.135.0"
)

// LongTextVersion is the first postgres-adapter version that gives no search index to a string field out of the
// search: searchable: false, or a max_length over 500 with no searchable setting (ST-SUP-RC01-OC53, decision
// ST-DECL-Q50). An adapter before it gave a search index to each public string field of a listed entity.
const LongTextVersion = "6.34.0"

// LongTextIndexed tells whether the record of a release pins a postgres-adapter before LongTextVersion: its
// 001_initial and its steps gave a search index to each public string field of a listed entity, also to long text. A
// version that does not parse, a record with no postgres-adapter pin, or no record, counts as such a release, so the
// check fails closed, as before does (security review of PR #22, L2). The runtime library does not tell the two
// apart: runtime v0.207.0 ran with postgres-adapter 6.33.0 and 6.34.0.
func LongTextIndexed(applied *AppliedState) bool {
	if applied == nil {
		return true
	}
	pin, pinned := applied.Components["postgres-adapter"]
	if !pinned {
		return true
	}
	version := "v" + strings.TrimPrefix(pin.Version, "v")
	return !semver.IsValid(version) || semver.Compare(version, "v"+LongTextVersion) < 0
}

// withLongTextIndexes gives a copy of the declaration in which each public string field out of the search with no
// searchable setting, of a live or a dropped entity, is marked searchable: the stored shape of a release whose
// generator gave it a search index (ST-GEN-INV40). A field that a relax with the item searchable of the declaration
// names keeps its form, as that relax drops the index. The Definition of a drop or a retype of such a field of a
// listed entity takes the item searchable, as the field that it gives back had its search index (security review of
// PR #22, M1).
func withLongTextIndexes(service *types.ServiceDeclaration) *types.ServiceDeclaration {
	out := *service
	searchable := true
	// A field that a relax with the item searchable of the base takes out of the search has no index in the base.
	dropped := map[[2]string]bool{}
	for _, change := range service.SchemaChanges {
		if change.RelaxesSearch() {
			dropped[[2]string{change.Entity, change.Field}] = true
		}
	}
	mark := func(entities []types.Entity) []types.Entity {
		copied := make([]types.Entity, len(entities))
		for i, entity := range entities {
			entity.Fields = append([]types.Field(nil), entity.Fields...)
			for j, field := range entity.Fields {
				if field.Searchable == nil && field.Public() && field.Unsearched() && !dropped[[2]string{entity.Name, field.ColumnName()}] {
					entity.Fields[j].Searchable = &searchable
				}
			}
			copied[i] = entity
		}
		return copied
	}
	out.Entities, out.DroppedEntities = mark(service.Entities), mark(service.DroppedEntities)
	out.SchemaChanges = append([]types.SchemaChange(nil), service.SchemaChanges...)
	for i, change := range out.SchemaChanges {
		if definition, ok := searchableDefinition(service, change); ok {
			out.SchemaChanges[i].Definition = definition
		}
	}
	return &out
}

// searchDefinitionFaults asks for the item searchable in each definition of a drop or a retype of the head that
// gives back a public long text field of a listed entity, when the generator of the base gave such a field its
// search index (LongTextIndexed): the item keeps that index in the 001_initial and the steps, so their bodies do not
// change (security review of PR #22, M1). A drop of the base takes the item too: it changes no body.
func searchDefinitionFaults(applied *AppliedState, head *types.ServiceDeclaration) []BaseFault {
	if !LongTextIndexed(applied) {
		return nil
	}
	var faults []BaseFault
	for _, change := range head.SchemaChanges {
		if definition, ok := searchableDefinition(head, change); ok {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: change.Entity, Field: change.Field, Message: fmt.Sprintf("the generator of the base gave %s.%s, which the %s %s gives back, its search index, and the definition does not keep it; add the item searchable to the definition: %s", change.Entity, change.Field, change.Kind, change.ID, definition)})
		}
	}
	// A dropped entity gives back its fields as the base stored them: a long text field keeps its index with
	// searchable: true, which ST-DECL-INV109 accepts on a dropped entity.
	for _, entity := range head.DroppedEntities {
		if !slices.ContainsFunc(head.DroppedCollections, func(c types.Collection) bool {
			return c.Entity == entity.Name && c.Lists()
		}) {
			continue
		}
		for _, field := range entity.Fields {
			if field.Searchable == nil && field.Public() && field.Unsearched() {
				faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Field: field.Name, Message: fmt.Sprintf("the generator of the base gave %s.%s of the dropped entity %s its search index, and the head does not keep it; set searchable: true on the field, so the 001_initial and the steps keep their bodies", entity.Name, field.Name, entity.Name)})
			}
		}
	}
	return faults
}

// searchableDefinition gives the Definition of a drop or a retype of a field with the item searchable added, when
// the field that the Definition gives is a public long text field with no searchable item, of an entity that a
// collection lists, and that no relax with the item searchable names: a release before postgres-adapter 6.34.0 gave
// it a search index (security review of PR #22, M1). The item goes before a pattern, which is the last item.
func searchableDefinition(service *types.ServiceDeclaration, change types.SchemaChange) (string, bool) {
	if change.Field == "" || change.Definition == "" || (change.Kind != "drop" && change.Kind != "retype") || !listed(service, change.Entity) {
		return "", false
	}
	// A relax with the item searchable of the field took it out of the search before the drop or the retype: the
	// undo of that relax gives back the index (ST-GEN-INV40).
	if slices.ContainsFunc(service.SchemaChanges, func(c types.SchemaChange) bool {
		return c.RelaxesSearch() && c.Entity == change.Entity && c.Field == change.Field
	}) {
		return "", false
	}
	var field types.Field
	var reason string
	if change.Kind == "drop" {
		var dropped gen.DroppedField
		dropped, reason = gen.DropDefinition(change.Definition)
		field = dropped.Field
	} else {
		field, reason = gen.DefinitionField(change.Definition)
	}
	if reason != "" || field.Searchable != nil || !field.Public() || !field.Unsearched() {
		return "", false
	}
	if before, pattern, found := strings.Cut(change.Definition, ", pattern"); found {
		return before + ", searchable, pattern" + pattern, true
	}
	return change.Definition + ", searchable", true
}

// ClearSecrets tells whether the record of a release names a postgres-adapter before SecretStorageVersion, or, with
// no postgres-adapter in the record, a runtime library before SecretRuntimeVersion: that release stores each field
// of sensitivity secret in clear, so its stored shape is the field in clear, and the head moves it to its sealed
// column with a seal from secret (walkthrough 13, W13-B1; ST-SUP-RC01-OC49). A version that does not parse, or a
// record with neither pin, counts as such a release, so the check fails closed (security review of PR #443, I3).
func ClearSecrets(applied *AppliedState) bool {
	return before(applied, SecretStorageVersion, SecretRuntimeVersion)
}

// before tells whether the record of a release names a postgres-adapter before adapter, or, with no postgres-adapter
// in the record, a runtime library before runtime; a version that does not parse, or no pin, counts as before.
func before(applied *AppliedState, adapter, runtime string) bool {
	if applied == nil {
		return true
	}
	if pin, pinned := applied.Components["postgres-adapter"]; pinned {
		version := "v" + strings.TrimPrefix(pin.Version, "v")
		return !semver.IsValid(version) || semver.Compare(version, "v"+adapter) < 0
	}
	if applied.Archetype != nil && applied.Archetype.Runtime != nil {
		version := applied.Archetype.Runtime.Version
		return !semver.IsValid(version) || semver.Compare(version, runtime) < 0
	}
	return true
}

// LostMemberRoles gives the roles of the members of a tenant that the released declaration of base has and head has not,
// the admin role too, in order (ST-DECL-EN29). The name of a role is its permanent ID: the people who hold a role that
// leaves the declaration keep its row and its tuple, with each permission that the schema still gives it. base is a base
// that CheckBase accepted as released.
func LostMemberRoles(base BaseSource, head *types.ServiceDeclaration) ([]string, error) {
	declared, _, err := parser.ReadServiceDeclaration(base.Declaration, "service.yaml at "+base.Ref)
	if err != nil {
		return nil, err
	}
	names := func(service *types.ServiceDeclaration) map[string]bool {
		out := map[string]bool{}
		if service.Tenancy != nil && service.Tenancy.Provisioning != nil {
			out[service.Tenancy.Provisioning.Admin] = true
			if service.Tenancy.Members != nil {
				for name := range service.Tenancy.Members.Roles {
					out[name] = true
				}
			}
		}
		return out
	}
	kept := names(head)
	var lost []string
	for name := range names(declared) {
		if !kept[name] {
			lost = append(lost, name)
		}
	}
	slices.Sort(lost)
	return lost, nil
}

// ReportAdapterVersion and ReportRuntimeVersion are the first postgres-adapter and runtime library versions whose
// processes report their release in stego_schema.releases (ST-SUP-RP09-LC14). The seal job and the contract of a seal
// see a release before the step only through those reports, so a seal needs a base that reports itself.
const (
	ReportAdapterVersion = "6.4.0"
	ReportRuntimeVersion = "v0.120.0"
)

// sealRuntimeFaults refuses a head with a new expand step of a seal when the record at the base names a
// postgres-adapter before ReportAdapterVersion, or, with no postgres-adapter, a runtime library before
// ReportRuntimeVersion, or neither: the processes of that release do not report themselves, so a write that they make
// to the clear column after the seal job passed its row is not seen, and the contract would drop it (security review
// of PR #443, H1; ST-SUP-RC01-OC49).
func sealRuntimeFaults(applied *AppliedState, base, head *types.ServiceDeclaration) []BaseFault {
	if !before(applied, ReportAdapterVersion, ReportRuntimeVersion) {
		return nil
	}
	kinds := map[string]string{}
	for _, change := range head.SchemaChanges {
		kinds[change.ID] = change.Kind
	}
	for _, step := range head.SchemaHistory[min(len(base.SchemaHistory), len(head.SchemaHistory)):] {
		if step.Phase != "expand" || kinds[step.Change] != "seal" {
			continue
		}
		return []BaseFault{{Rule: StepLedgerRule, Entity: changeEntity(head, step.Change), Message: fmt.Sprintf(
			"the base runs a release whose processes do not report themselves (postgres-adapter before %s or runtime library before %s, or no pin), so the seal job and the contract of the seal %s cannot see its writes to the clear column; deploy a release with the runtime library %s or later, with no new schema step, first, and then declare the seal", ReportAdapterVersion, ReportRuntimeVersion, step.Change, ReportRuntimeVersion)}}
	}
	return nil
}

// SealSwitchRuntimeVersion is the first runtime library version whose release of the expand step of a seal goes on
// after the contract step drops the clear column: it then reads and writes the sealed column alone
// (ST-SUP-RP10-LC49; walkthrough 14, W14-B6).
const SealSwitchRuntimeVersion = "v0.150.0"

// sealContractFaults refuses a head with a new contract step of a seal when the record at the base names a runtime
// library before SealSwitchRuntimeVersion, or none: the processes of that release, the release of the expand step,
// need the clear column, so each of their writes and reads of the entity fails once the contract drops it
// (ST-SUP-RC01-OC49). A pin that does not parse counts as such a release.
func sealContractFaults(applied *AppliedState, base, head *types.ServiceDeclaration) []BaseFault {
	if applied != nil && applied.Archetype != nil && applied.Archetype.Runtime != nil {
		version := applied.Archetype.Runtime.Version
		if semver.IsValid(version) && semver.Compare(version, SealSwitchRuntimeVersion) >= 0 {
			return nil
		}
	}
	kinds := map[string]string{}
	for _, change := range head.SchemaChanges {
		kinds[change.ID] = change.Kind
	}
	for _, step := range head.SchemaHistory[min(len(base.SchemaHistory), len(head.SchemaHistory)):] {
		if step.Phase != "contract" || kinds[step.Change] != "seal" {
			continue
		}
		return []BaseFault{{Rule: StepLedgerRule, Entity: changeEntity(head, step.Change), Message: fmt.Sprintf(
			"the base runs a release with the runtime library before %s, or no pin, whose processes need the clear column of the seal %s, so each of their writes and reads of the entity would fail after its contract step drops the column; deploy a release with the runtime library %s or later, with the seal still at expand, first, and then declare the contract step", SealSwitchRuntimeVersion, step.Change, SealSwitchRuntimeVersion)}}
	}
	return nil
}

// sealTogetherFaults refuses a head with a new contract step of a seal of an entity while the base holds another seal
// of the same entity open, at expand, that the head does not contract too: the release of the base switches the entity
// to its statements after the contract only when every clear column of its open seals is gone (AfterSeal), so with one
// clear column dropped and another there each of its writes and reads of the entity would fail (security review of
// PR #452, L3; ST-SUP-RC01-OC49). The remedy is to contract the open seals of an entity in one release.
func sealTogetherFaults(base, head *types.ServiceDeclaration) []BaseFault {
	changes := map[string]types.SchemaChange{}
	for _, change := range head.SchemaChanges {
		changes[change.ID] = change
	}
	open := map[string][]string{}
	for _, change := range base.SchemaChanges {
		if change.Kind == "seal" && phaseOf(base, change.ID) == "expand" {
			open[change.Entity] = append(open[change.Entity], change.ID)
		}
	}
	var faults []BaseFault
	named := map[string]bool{}
	for _, step := range head.SchemaHistory[min(len(base.SchemaHistory), len(head.SchemaHistory)):] {
		change, ok := changes[step.Change]
		if step.Phase != "contract" || !ok || change.Kind != "seal" || named[change.Entity] {
			continue
		}
		var left []string
		for _, id := range open[change.Entity] {
			if phaseOf(head, id) != "contract" {
				left = append(left, id)
			}
		}
		if len(left) == 0 {
			continue
		}
		named[change.Entity] = true
		faults = append(faults, BaseFault{Rule: StepLedgerRule, Entity: change.Entity, Message: fmt.Sprintf(
			"the head contracts the seal %s of %s while the base holds the seal %s of the same entity open; the release of the base reads and writes the sealed columns alone only when the clear column of each open seal of the entity is gone, so after this contract each of its writes and reads of %s would fail; declare the contract step of each open seal of %s in the same release",
			change.ID, change.Entity, strings.Join(left, ", "), change.Entity, change.Entity)})
	}
	return faults
}

// findStoredField gives the field of the entity of the declaration, live or dropped.
func findStoredField(service *types.ServiceDeclaration, entity, name string) (types.Field, bool) {
	for _, e := range append(slices.Clone(service.Entities), service.DroppedEntities...) {
		if e.Name != entity {
			continue
		}
		for _, f := range e.Fields {
			if f.Name == name {
				return f, true
			}
		}
	}
	return types.Field{}, false
}

// withClearSecrets gives a copy of the declaration in which each field of sensitivity secret, of a live or a dropped
// entity, is marked as stored in clear (types.Field.ClearStored): the stored shape of a release whose generator stored
// it in clear, with its CHECKs and no search index.
func withClearSecrets(service *types.ServiceDeclaration) *types.ServiceDeclaration {
	out := *service
	clearOf := func(entities []types.Entity) []types.Entity {
		copied := make([]types.Entity, len(entities))
		for i, entity := range entities {
			entity.Fields = append([]types.Field(nil), entity.Fields...)
			for j := range entity.Fields {
				if entity.Fields[j].Secret() {
					entity.Fields[j].ClearStored, entity.Fields[j].CompareOnly = true, false
				}
			}
			copied[i] = entity
		}
		return copied
	}
	out.Entities, out.DroppedEntities = clearOf(service.Entities), clearOf(service.DroppedEntities)
	return &out
}

// StepLedgerVersion is the first postgres-adapter version that holds ST-SUP-RC01-OC28, as the introduced_in of that
// output contract names it: its ledger accepts the rows of a later schema step within their compatible_with sets.
const StepLedgerVersion = "6.1.0"

// StepLedgerRule is the rule that refuses a new schema step on a base whose postgres-adapter does not hold
// ST-SUP-RC01-OC28.
const StepLedgerRule = "ST-GEN-INV36"

// ledgerVersionFaults refuses a head with a new schema step, one after the steps of the base, when the record at
// the base pins a postgres-adapter version before StepLedgerVersion: that release refuses a ledger longer than its
// own, so it cannot restart after the step's migration. The fault names the version to deploy first (ST-GEN-INV36).
// A base with no postgres-adapter has no ledger to refuse.
func ledgerVersionFaults(applied *AppliedState, base, head *types.ServiceDeclaration) []BaseFault {
	if len(head.SchemaHistory) <= len(base.SchemaHistory) {
		return nil
	}
	adapter, pinned := applied.Components["postgres-adapter"]
	if !pinned {
		return nil
	}
	version := "v" + strings.TrimPrefix(adapter.Version, "v")
	if semver.IsValid(version) && semver.Compare(version, "v"+StepLedgerVersion) >= 0 {
		return nil
	}
	step := head.SchemaHistory[len(base.SchemaHistory)]
	return []BaseFault{{Rule: StepLedgerRule, Entity: changeEntity(head, step.Change), Message: fmt.Sprintf(
		"the base runs postgres-adapter %s, whose ledger refuses the row of a new schema step such as %s at %s, so its pods cannot restart after the step's migration; deploy a release with postgres-adapter %s or later, with no new schema step, first", adapter.Version, step.Change, step.Phase, StepLedgerVersion)}}
}

// SyncRuntimeVersion is the first runtime library version whose schema check accepts the sync trigger of template
// version 2 with the completeness CHECK of its step, NOT VALID or validated (decision on ST-SUP-Q120 (c),
// orchestrator under the owner's delegation, 2026-11-14), after template version 1 as the decisions on findings F3
// and F4 of the schema-change research fixed it, with the writer marker, the backfill bypass and the guarded
// conversions (orchestrator under the owner's delegation, 2026-11-13).
const SyncRuntimeVersion = "v0.95.0"

// syncKinds are the kinds of schema change whose step at expand adds a sync trigger.
var syncKinds = map[string]bool{"retype": true, "require": true}

// syncRuntimeFaults refuses a head with a new expand step of a retype or a require when the record at the
// base pins a runtime library before SyncRuntimeVersion, or none: the schema check of that release refuses the sync
// trigger of the step, so its pods cannot restart after the step's migration. The fault names the runtime version to
// deploy first (ST-GEN-INV36; decision on finding F11, orchestrator under the owner's delegation, 2026-11-13). A
// base with no postgres-adapter has no schema check of its tables.
func syncRuntimeFaults(applied *AppliedState, base, head *types.ServiceDeclaration) []BaseFault {
	if _, pinned := applied.Components["postgres-adapter"]; !pinned {
		return nil
	}
	version := ""
	if applied.Archetype != nil && applied.Archetype.Runtime != nil {
		version = applied.Archetype.Runtime.Version
	}
	if semver.IsValid(version) && semver.Compare(version, SyncRuntimeVersion) >= 0 {
		return nil
	}
	kinds := map[string]string{}
	for _, change := range head.SchemaChanges {
		kinds[change.ID] = change.Kind
	}
	for _, step := range head.SchemaHistory[min(len(base.SchemaHistory), len(head.SchemaHistory)):] {
		if step.Phase != "expand" || !syncKinds[kinds[step.Change]] {
			continue
		}
		pinned := version
		if pinned == "" {
			pinned = "no runtime library"
		}
		return []BaseFault{{Rule: StepLedgerRule, Entity: changeEntity(head, step.Change), Message: fmt.Sprintf(
			"the base runs %s, whose schema check refuses the sync trigger of the %s step %s at expand, so its pods cannot restart after the step's migration; deploy a release with the runtime library %s or later, with no new schema step, first", pinned, kinds[step.Change], step.Change, SyncRuntimeVersion)}}
	}
	return nil
}

// validateBaseSchema enforces ST-GEN-INV33 on a head declaration against the declaration of a base that has a
// record: the head's schema steps start with the base's steps in the same order and unchanged, the base's schema
// changes stay as they are, also the fill value of a retype (ST-GEN-Q24 (c)), no change gets its expand and its
// contract step in one release, and the baseline of the head, its stored shape with every schema step undone, is
// the baseline of the base. STEGO cannot count rows, so it takes each table of the base as a table with rows.
func validateBaseSchema(applied *AppliedState, base, head *types.ServiceDeclaration) []BaseFault {
	ids := identities{base: base, head: head, explained: map[[2]string]bool{}}
	faults := ids.faults()
	faults = append(faults, ids.changeFaults()...)
	faults = append(faults, apiNameFaults(base, head)...)
	faults = append(faults, baseStepFaults(base, head)...)
	faults = append(faults, baseChangeFaults(applied, base, head)...)
	faults = append(faults, onePhaseFaults(base, head)...)
	faults = append(faults, uniqueAddFaults(base, head)...)
	faults = append(faults, relaxFaults(base, head)...)
	faults = append(faults, withinFaults(base, head)...)
	faults = append(faults, untrashFaults(base, head)...)
	faults = append(faults, followsFaults(base, head)...)
	faults = append(faults, droppedEntityFaults(base, head)...)
	faults = append(faults, eventFieldFaults(base, head)...)
	faults = append(faults, resourceTypeFaults(base, head)...)
	faults = append(faults, shareFaults(base, head)...)
	faults = append(faults, valueFromFaults(base, head)...)
	generated, ok := generatedBaselines(applied, base, head)
	if !ok {
		// Generation does not carry out each kind of the declarations yet, so the indexes are compared as the
		// collections describe them.
		faults = append(faults, collectionIndexFaults(base, head)...)
	}
	// A drop of a field whose seal is open has a fault that names the seal, and a drop or a retype whose definition
	// needs the item searchable one that names the item, in place of the fault of its stored form.
	sealDrops := append(openSealDropFaults(base, head), searchDefinitionFaults(applied, head)...)
	named := maps.Clone(ids.explained)
	for _, fault := range sealDrops {
		named[[2]string{fault.Entity, fault.Field}] = true
	}
	shapeFaults := sealDrops
	for _, fault := range baselineFaults(ids, shapeAt(base, 0), shapeAt(head, 0)) {
		if !named[[2]string{fault.Entity, fault.Field}] {
			shapeFaults = append(shapeFaults, fault)
		}
	}
	// The baselines leave out what a step of the base added, required or retyped, so the head with only its new
	// steps undone must also be the stored shape of the base as it runs now, with every field in full.
	for _, fault := range shapeFaults {
		named[[2]string{fault.Entity, fault.Field}] = true
	}
	for _, fault := range baselineFaults(ids, shapeAt(base, len(base.SchemaHistory)+1), shapeAt(head, len(base.SchemaHistory))) {
		if !named[[2]string{fault.Entity, fault.Field}] {
			shapeFaults = append(shapeFaults, fault)
		}
	}
	faults = append(faults, shapeFaults...)
	if ok {
		faults = append(faults, generated.faults(faults)...)
	}
	return faults
}

// openSealDropFaults refuses a drop that the head declares of a field whose seal the base holds open, or of the
// entity of such a field: the base has the expand step of the seal and not its contract step, so the release that
// runs now reads and writes the clear and the sealed column of the field. The fault names the seal and tells to
// contract it first (ST-SUP-RC01-OC49-T10, ST-SUP-RC01-OC49-T11). A drop of a field that the base stores secret,
// whose definition gives the field in clear, has a fault that says to add the item secret.
func openSealDropFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	for _, drop := range head.SchemaChanges {
		if drop.Kind != "drop" || slices.ContainsFunc(base.SchemaChanges, func(c types.SchemaChange) bool { return c.ID == drop.ID }) {
			continue
		}
		sealed := false
		for _, seal := range base.SchemaChanges {
			if seal.Kind != "seal" || seal.Entity != drop.Entity || (drop.Field != "" && seal.Field != drop.Field) ||
				!slices.Contains(base.SchemaHistory, types.SchemaStep{Change: seal.ID, Phase: "expand"}) ||
				slices.Contains(base.SchemaHistory, types.SchemaStep{Change: seal.ID, Phase: "contract"}) {
				continue
			}
			sealed = true
			removes := fmt.Sprintf("%s.%s", drop.Entity, drop.Field)
			if drop.Field == "" {
				removes = fmt.Sprintf("the entity %s with %s.%s", drop.Entity, drop.Entity, seal.Field)
			}
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: drop.Entity, Field: drop.Field, Message: fmt.Sprintf(
				"the drop %s removes %s, whose seal %s is open in the base: the release that runs now reads and writes the clear and the sealed column of %s; "+
					"contract the seal first, with the step {change: %s, phase: contract} in a release of its own, then drop it in a later release, with the item secret in the definition of a sealed field",
				drop.ID, removes, seal.ID, seal.Field, seal.ID),
				Declare: []SuggestedChange{suggestion(base, seal.ID, "contract")}})
		}
		// A drop of a field that the base stores secret gives it in its Definition with the item secret, so the
		// field that the drop brings back has the stored form of the base (security review of PR #468, I2).
		if entity, found := findStoredEntity(base, drop.Entity); found && drop.Field != "" && !sealed {
			at := slices.IndexFunc(entity.Fields, func(f types.Field) bool { return f.Name == drop.Field })
			if dropped, reason := gen.DropDefinition(drop.Definition); at >= 0 && reason == "" && entity.Fields[at].Secret() && !entity.Fields[at].ClearStored && !dropped.Field.Secret() {
				faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: drop.Entity, Field: drop.Field, Message: fmt.Sprintf(
					"the definition of the drop %s gives %s.%s in clear, but the base stores it as a secret; add the item secret to the definition, before a pattern",
					drop.ID, drop.Entity, drop.Field)})
			}
		}
	}
	return faults
}

// droppedEntityFaults refuses a drop of an entity of the base that the head does not keep declared with dropped_by:
// the baseline and the contract come from the declaration alone, so the entity and the collections over it stay as
// the base has them (ST-DECL-INV58, ST-GEN-Q47).
func droppedEntityFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	for _, change := range head.SchemaChanges {
		if change.Kind != "drop" || change.Field != "" {
			continue
		}
		_, inBase := findStoredEntity(base, change.Entity)
		kept := slices.ContainsFunc(head.DroppedEntities, func(e types.Entity) bool { return e.Name == change.Entity && e.DroppedBy == change.ID })
		if inBase && !kept {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: change.Entity, Message: fmt.Sprintf("the drop %s removes the entity %s from the head; the release that runs now still reads and writes its table, and the migrations come from the declaration alone, so keep the entity and its collections as the base has them, with dropped_by: %s", change.ID, change.Entity, change.ID)})
		}
	}
	return faults
}

// invariantsMoved names the declared invariants on the entity, or on the parent of a sum_limit, that the head adds
// to the base or removes from it, such as "adds the invariant within_budget (sum_limit on Allocation.amount)", or
// gives "" when the head keeps them all.
func invariantsMoved(base, head []types.DeclaredInvariant, entity string) string {
	on := func(invariant types.DeclaredInvariant) bool {
		name, _, _ := strings.Cut(invariant.On, ".")
		parent, _, _ := strings.Cut(invariant.Parent, ".")
		return name == entity || (invariant.Kind == "sum_limit" && strings.EqualFold(parent, entity))
	}
	named := func(list []types.DeclaredInvariant, invariant types.DeclaredInvariant) bool {
		return slices.ContainsFunc(list, func(i types.DeclaredInvariant) bool { return i.Name == invariant.Name })
	}
	var parts []string
	for _, invariant := range head {
		if on(invariant) && !named(base, invariant) {
			parts = append(parts, fmt.Sprintf("adds the invariant %s (%s on %s)", invariant.Name, invariant.Kind, invariant.On))
		}
	}
	for _, invariant := range base {
		if on(invariant) && !named(head, invariant) {
			parts = append(parts, fmt.Sprintf("removes the invariant %s (%s on %s)", invariant.Name, invariant.Kind, invariant.On))
		}
	}
	return strings.Join(parts, " and ")
}

// baselineOutput is what the postgres-adapter generator gives for the baselines of the base and of the head: the
// tables of 001_initial and the digest of the schema marker (postgresadapter.Baseline).
type baselineOutput struct {
	base, head             []postgresadapter.BaselineTable
	baseMarker, headMarker string
	// headChanges are the schema changes of the head, by which a fault of a changed table names its cause.
	headChanges []types.SchemaChange
	// baseInvariants and headInvariants are the declared invariants of the base and of the head, by which a fault of
	// changed indexes names an invariant that the head adds or removes (security review of PR #75, I1).
	baseInvariants, headInvariants []types.DeclaredInvariant
	// built is the baseline of the base as the generator of its release built it, when that is a postgres-adapter
	// before PublicSearchVersion and the base writes sensitivity: public on a field: that generator gave no search
	// index on such a field (decision ST-DECL-Q46 (a)).
	built []postgresadapter.BaselineTable
}

// PublicSearchVersion and PublicSearchRuntimeVersion are the first postgres-adapter and runtime library versions
// whose generator reads a field written sensitivity: public as a field with no sensitivity, so a list searches it and
// 001_initial gives its search index (decision ST-DECL-Q46 (a)).
const (
	PublicSearchVersion        = "6.19.0"
	PublicSearchRuntimeVersion = "v0.158.0"
)

// writtenPublic gives a copy of the entities with each field written sensitivity: public marked pii, which, as the
// generator before PublicSearchVersion read it, has no search index; and whether any field was written so.
func writtenPublic(entities []types.Entity) ([]types.Entity, bool) {
	out, any := slices.Clone(entities), false
	for i := range out {
		out[i].Fields = slices.Clone(out[i].Fields)
		for j := range out[i].Fields {
			if out[i].Fields[j].Sensitivity == "public" {
				out[i].Fields[j].Sensitivity, any = "pii", true
			}
		}
	}
	return out, any
}

// generatedBaselines gives what the postgres-adapter generator writes for the baselines of the base and of the head,
// each with its own tenancy: the base with the tenancy component when the record at the base names it (or, for a
// record that names no component, when its settings select it), and the head when its settings select it
// (selectComponents). No archetype or mixin holds the tenancy component, so the settings alone select it. It gives
// false, so that the check compares the indexes that the collections describe, when the record names components and
// no postgres-adapter, and when generation does not carry out a kind of schema change of either declaration yet.
func generatedBaselines(applied *AppliedState, base, head *types.ServiceDeclaration) (*baselineOutput, bool) {
	selected := func(service *types.ServiceDeclaration) []string {
		var names []string
		for _, s := range selectComponents(service) {
			names = append(names, s.Component)
		}
		return names
	}
	baseComponents := selected(base)
	if applied != nil && len(applied.Components) > 0 {
		if _, adapter := applied.Components["postgres-adapter"]; !adapter {
			return nil, false
		}
		baseComponents = nil
		if _, tenancy := applied.Components[gen.TenancyComponent]; tenancy {
			baseComponents = []string{gen.TenancyComponent}
		}
	}
	baseline := func(service *types.ServiceDeclaration, components []string, older bool) ([]postgresadapter.BaselineTable, string, error) {
		entities, dropped, err := storedEntities(service, service.SchemaChanges)
		if err != nil {
			return nil, "", err
		}
		if older {
			var written bool
			if entities, written = writtenPublic(entities); !written {
				return nil, "", nil
			}
		}
		return postgresadapter.Baseline(gen.Context{Entities: entities, Collections: service.Collections,
			SchemaChanges: service.SchemaChanges, SchemaHistory: service.SchemaHistory, Invariants: service.Invariants, Tenancy: pooledTenancy(service, components),
			DroppedEntities: dropped, DroppedCollections: service.DroppedCollections, EntityOrder: service.EntityOrder, CollectionOrder: service.CollectionOrder})
	}
	out := &baselineOutput{headChanges: head.SchemaChanges, baseInvariants: base.Invariants, headInvariants: head.Invariants}
	var err error
	if out.base, out.baseMarker, err = baseline(base, baseComponents, false); err != nil {
		return nil, false
	}
	if out.head, out.headMarker, err = baseline(head, selected(head), false); err != nil {
		return nil, false
	}
	if before(applied, PublicSearchVersion, PublicSearchRuntimeVersion) {
		if out.built, _, err = baseline(base, baseComponents, true); err != nil {
			return nil, false
		}
	}
	return out, true
}

// faults compares the generated baselines of the base and the head, table by table, and gives a fault for each
// table whose CREATE TABLE or indexes in 001_initial differ, for a new order of the tables, and for a new digest of
// the marker: a database with rows holds the 001_initial and the marker of the base, so the head's migration job or
// marker check would fail on it (ST-GEN-INV33, ST-SUP-RC01-OC41, ST-SUP-RC01-OC42). An entity that an earlier fault
// names gets no second fault here, and the order and the marker get one only when no other fault names their cause.
func (o *baselineOutput) faults(earlier []BaseFault) []BaseFault {
	if o == nil {
		return nil
	}
	named := map[string]bool{}
	for _, fault := range earlier {
		named[fault.Entity] = true
	}
	headTables := map[string]postgresadapter.BaselineTable{}
	for _, table := range o.head {
		headTables[table.Table] = table
	}
	var faults []BaseFault
	builtTables := map[string]postgresadapter.BaselineTable{}
	for _, table := range o.built {
		builtTables[table.Table] = table
	}
	for _, now := range o.base {
		if built, ok := builtTables[now.Table]; ok && !named[now.Entity] && built.Indexes != now.Indexes {
			// The database holds the indexes that the generator of the base built, and from PublicSearchVersion
			// 001_initial gives a search index on a field written public (decision ST-DECL-Q46 (a)).
			named[now.Entity] = true
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: now.Entity, Message: fmt.Sprintf(
				"the base writes sensitivity: public on a field of %s that a list searches, and its release (postgres-adapter before %s) built no search index on it; from postgres-adapter %s a field written public is searched as one with no sensitivity, so 001_initial gives\n%sand the database holds\n%sNo schema change builds such an index yet, so the next migration job of a database with rows would fail; keep the release of the base until a schema change can build the index (ST-DECL-Q46)", now.Entity, PublicSearchVersion, PublicSearchVersion, now.Indexes, built.Indexes)})
		}
	}
	for _, before := range o.base {
		after, ok := headTables[before.Table]
		switch {
		case named[before.Entity]:
		case !ok:
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: before.Entity, Message: fmt.Sprintf(
				"the baseline of the head has no table %s, and 001_initial of the base creates it; keep the entity %s of the base, or declare the schema change that removes it", before.Table, before.Entity)})
		case before.Create != after.Create:
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: before.Entity, Message: fmt.Sprintf(
				"the head changes the table %s of 001_initial with no schema step: %sA database with rows holds the table of the base, so the head's migration job would fail its ledger check; keep the fields of %s in the order and with the settings of the base, and declare each change as a schema change", before.Table, createDifference(before, after, o.headChanges), before.Entity)})
		case before.Indexes != after.Indexes && invariantsMoved(o.baseInvariants, o.headInvariants, before.Entity) != "":
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: before.Entity, Message: fmt.Sprintf(
				"the head %s; the migration emits a declared invariant in 001_initial of its table only, and a database with rows holds the table of the base, so the next migration job would fail its schema check; keep the invariants on %s as the base has them, and declare a new invariant on an entity of a later release",
				invariantsMoved(o.baseInvariants, o.headInvariants, before.Entity), before.Entity)})
		case before.Indexes != after.Indexes:
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: before.Entity, Message: fmt.Sprintf(
				"the collections or the fields over %s change its indexes in 001_initial: the base gives\n%sand the head gives\n%sNo schema change builds such an index yet, so the next migration job of a database with rows would fail; keep the list, the scope and implicit fields, the upsert keys of the collections over %s and the sensitivity of its searched fields as the base has them", before.Entity, before.Indexes, after.Indexes, before.Entity)})
		}
	}
	if len(earlier) > 0 || len(faults) > 0 {
		return faults
	}
	baseOrder, headOrder := make([]string, len(o.base)), []string{}
	for i, table := range o.base {
		baseOrder[i] = table.Table
	}
	for _, table := range o.head {
		if slices.Contains(baseOrder, table.Table) {
			headOrder = append(headOrder, table.Table)
		}
	}
	switch {
	case len(o.head) != len(o.base) || !slices.Equal(baseOrder, headOrder):
		faults = append(faults, BaseFault{Rule: BaseCompatRule, Message: fmt.Sprintf(
			"the baseline of the head creates the tables (%s) and the base creates (%s) in 001_initial; a database with rows holds the 001_initial of the base, so keep the entities of the base and their references as the base has them, and add each new entity with a schema step", strings.Join(headOrder, ", "), strings.Join(baseOrder, ", "))})
	case o.baseMarker != o.headMarker:
		faults = append(faults, BaseFault{Rule: BaseCompatRule, Message: fmt.Sprintf(
			"the schema marker of the head has the digest %s and the base has %s; a database with rows holds the marker of the base, so the head would fail its marker check; keep the stored shape of the base", o.headMarker, o.baseMarker)})
	}
	return faults
}

// collectionIndexFaults refuses a head that changes, with no schema step, an index that the collections over an
// entity of the base give: whether a collection lists the entity, the scope and implicit fields of a collection that
// lists it, which have a search index (ST-SUP-RP11-LC20), or an upsert key, which has a unique index. No kind of
// schema change builds such an index yet, so a change of it would change the indexes of 001_initial and fail the
// migration job of a database with rows (decision on ST-GEN-Q13 part 1 (b), 2026-11-13).
func collectionIndexFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	for _, entity := range base.Entities {
		if _, kept := findStoredEntity(head, entity.Name); !kept {
			continue
		}
		before, after := collectionIndexes(base, entity.Name), collectionIndexes(head, entity.Name)
		if before != after {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Message: fmt.Sprintf(
				"the collections over %s change its indexes: the base gives %s and the head gives %s. No schema change builds an index of a collection yet, so the next migration job of a database with rows would fail; keep the list, the scope and implicit fields and the upsert keys of the collections over %s as the base has them",
				entity.Name, before, after, entity.Name)})
		}
	}
	return faults
}

// collectionIndexes describes the indexes that the collections of the declaration give the entity: whether a collection
// lists it, the fields with a search index when a collection lists it, and each upsert key, each part in a fixed
// order. The fields with a search index are those that 001_initial indexes, as the postgres-adapter's searchColumns
// gives them: the scope and implicit fields of each collection that lists the entity, and each field that the search
// takes (postgresadapter.Searchable) and that no add step adds, as the migration of that step builds its index.
func collectionIndexes(service *types.ServiceDeclaration, entity string) string {
	position := map[string]int{}
	for i, step := range service.SchemaHistory {
		if _, seen := position[step.Change]; !seen {
			position[step.Change] = i
		}
	}
	// A change with no step yet comes after each one with a step.
	at := func(change types.SchemaChange) int {
		if i, ok := position[change.ID]; ok {
			return i
		}
		return len(service.SchemaHistory)
	}
	added := map[string]bool{}
	// first is the first retype of each field in the order of the schema history: the baseline has the field of its
	// type From, so the search index of 001_initial follows that field, not the declared one (review of PR #314, L14).
	first := map[string]types.SchemaChange{}
	// sealedFrom is the sensitivity before its seal of each field that a seal names: 001_initial creates the clear
	// column with the index of that sensitivity, so a seal from public keeps the search index of the field
	// (walkthrough 17, W17-B2).
	sealedFrom := map[string]string{}
	searched := map[string]bool{}
	for _, change := range service.SchemaChanges {
		if change.Entity != entity {
			continue
		}
		switch change.Kind {
		case "seal":
			sealedFrom[change.Field] = change.From
		case "add", "require":
			if change.Field != "" {
				added[change.Field] = true
			}
		case "relax":
			// 001_initial gives the search index that a relax with the item searchable drops (ST-SUP-RC01-OC53).
			if change.RelaxesSearch() {
				searched[change.Field] = true
			}
		case "retype":
			if earlier, seen := first[change.Field]; !seen || at(change) < at(earlier) {
				first[change.Field] = change
			}
		}
	}
	listed := false
	filtered := map[string]bool{}
	var upserts []string
	for _, collection := range service.Collections {
		if collection.Entity != entity {
			continue
		}
		if collection.Lists() {
			listed = true
			for field := range collection.Scope {
				filtered[field] = true
			}
			for field := range collection.Implicit {
				filtered[field] = true
			}
		}
		if len(collection.UpsertKey) > 0 {
			upserts = append(upserts, "("+strings.Join(collection.UpsertLookup(), ", ")+")")
		}
	}
	if declared, ok := findStoredEntity(service, entity); ok && listed {
		// A dropped field is in 001_initial with its search index, as its Definition gives it (ST-DECL-EN21).
		fields := slices.Clone(declared.Fields)
		for _, change := range service.SchemaChanges {
			if change.Kind != "drop" || change.Entity != entity || change.Field == "" {
				continue
			}
			if dropped, reason := gen.DropDefinition(change.Definition); reason == "" && !slices.ContainsFunc(fields, func(f types.Field) bool { return f.Name == change.Field }) {
				dropped.Field.Name = change.Field
				fields = append(fields, dropped.Field)
			}
		}
		for _, field := range fields {
			if retype, ok := first[field.Name]; ok {
				sensitivity := field.Sensitivity
				field = gen.RetypeField(retype)
				field.Sensitivity = sensitivity
			}
			if from, sealed := sealedFrom[field.Name]; sealed {
				// No from is the same as from: public (docs/schema-changes.md, Seal steps).
				field.Sensitivity = from
			}
			if searched[field.ColumnName()] {
				yes := true
				field.Searchable = &yes
			}
			if !added[field.Name] && postgresadapter.Searchable(field) {
				filtered[field.Name] = true
			}
		}
	}
	fields := slices.Sorted(maps.Keys(filtered))
	slices.Sort(upserts)
	return fmt.Sprintf("listed %t, list fields [%s], upsert keys [%s]", listed, strings.Join(fields, ", "), strings.Join(upserts, ", "))
}

// uniqueAddFaults refuses a new add of a field that is unique and has a default, on an entity of the base: every
// row that the table holds gets the default, so the unique index cannot be built.
func uniqueAddFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	for _, change := range head.SchemaChanges {
		if change.Kind != "add" || change.Field == "" || slices.ContainsFunc(base.SchemaChanges, func(c types.SchemaChange) bool { return c.ID == change.ID }) {
			continue
		}
		if _, declared := findStoredEntity(base, change.Entity); !declared {
			continue
		}
		entity, _ := findStoredEntity(head, change.Entity)
		for _, field := range entity.Fields {
			if field.Name == change.Field && (field.Unique || len(field.UniqueComposite) > 0) && field.Default != nil {
				faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: change.Entity, Field: change.Field, Message: fmt.Sprintf("the add %s gives %s.%s both unique and a default; every row of the table gets the default, so its unique index cannot be built: remove the default and make the field optional, or leave out unique", change.ID, change.Entity, change.Field)})
			}
		}
	}
	for _, change := range head.SchemaChanges {
		if change.Kind != "unique" || slices.ContainsFunc(base.SchemaChanges, func(c types.SchemaChange) bool { return c.ID == change.ID }) {
			continue
		}
		if slices.ContainsFunc(base.Invariants, func(invariant types.DeclaredInvariant) bool { return invariant.Name == change.Field }) {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: change.Entity, Field: change.Field, Message: fmt.Sprintf("the unique change %s names %s, an invariant that the base declares; a unique change makes a new invariant, so give it a name that the base does not use", change.ID, change.Field)})
		}
	}
	return faults
}

func findStoredEntity(service *types.ServiceDeclaration, name string) (types.Entity, bool) {
	for _, entity := range service.Entities {
		if entity.Name == name {
			return entity, true
		}
	}
	return types.Entity{}, false
}

// baseStepFaults refuses a head whose schema history does not start with the base's steps in the same order.
func baseStepFaults(base, head *types.ServiceDeclaration) []BaseFault {
	for i, step := range base.SchemaHistory {
		if i < len(head.SchemaHistory) && head.SchemaHistory[i] == step {
			continue
		}
		found := "no step"
		if i < len(head.SchemaHistory) {
			found = fmt.Sprintf("the step %s %s", head.SchemaHistory[i].Change, head.SchemaHistory[i].Phase)
		}
		return []BaseFault{{Rule: BaseCompatRule, Entity: changeEntity(base, step.Change), Message: fmt.Sprintf("schema_history[%d] of the base is the step %s %s, and the head has %s there; the head's schema history must start with the base's steps in the same order and unchanged, and put each new step at the end", i, step.Change, step.Phase, found)}}
	}
	return nil
}

// baseChangeFaults refuses a head that removes a schema change of the base or changes it in any way.
func baseChangeFaults(applied *AppliedState, base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	for _, change := range base.SchemaChanges {
		index := slices.IndexFunc(head.SchemaChanges, func(c types.SchemaChange) bool { return c.ID == change.ID })
		if index < 0 {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: change.Entity, Field: change.Field, Message: fmt.Sprintf("the head removes the schema change %s of the base; the declaration keeps every schema change, also a finished one, until a new baseline folds it (ST-GEN-UC15-R03)", change.ID)})
			continue
		}
		// A fill value of a retype is in the text of its expand step, which the ledger digest covers, so it does not
		// change either (decision on ST-GEN-Q24 (c), orchestrator under the owner's delegation, 2026-11-14).
		now := head.SchemaChanges[index]
		if baseMarked(applied, change, now, head) {
			// The generator of the base gave the field of the Definition its search index (security review of PR #22,
			// M1): searchDefinitionFaults asks for the item searchable in the definition.
			continue
		}
		if !reflect.DeepEqual(now, change) {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: change.Entity, Field: change.Field, Message: fmt.Sprintf("the head changes the schema change %s of the base; a schema change that a release declared stays as it is, also its fill value, which its expand step holds", change.ID)})
		}
	}
	return faults
}

// baseMarked tells whether a schema change of the base differs from the same change of the head only in the item
// searchable that withLongTextIndexes put in its Definition: the base runs a postgres-adapter before
// LongTextVersion, and the base Definition is exactly the head Definition with the item added where
// searchableDefinition puts it. Any other change of the Definition, also of a word that holds "searchable", is a
// change of the base (security review sec-22c, N1).
func baseMarked(applied *AppliedState, change, now types.SchemaChange, head *types.ServiceDeclaration) bool {
	if !LongTextIndexed(applied) || change.Definition == now.Definition {
		return false
	}
	marked, ok := searchableDefinition(head, now)
	if !ok || marked != change.Definition {
		return false
	}
	now.Definition = change.Definition
	return reflect.DeepEqual(now, change)
}

// onePhaseFaults refuses a head whose new steps give one schema change its expand and its contract step, because
// the release before the contract step must run on the expanded schema first.
func onePhaseFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	if len(head.SchemaHistory) <= len(base.SchemaHistory) {
		return nil
	}
	newSteps := head.SchemaHistory[len(base.SchemaHistory):]
	for _, step := range newSteps {
		if step.Phase != "contract" {
			continue
		}
		if slices.Contains(newSteps, types.SchemaStep{Change: step.Change, Phase: "expand"}) {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: changeEntity(head, step.Change), Message: fmt.Sprintf("the head gives the schema change %s its expand and its contract step in one release; a release moves each change one phase, so remove the contract step and put it at the end of the schema history of the next release", step.Change), Declare: []SuggestedChange{suggestion(head, step.Change, "expand")}})
		}
	}
	return faults
}

func suggestion(service *types.ServiceDeclaration, id, phase string) SuggestedChange {
	for _, change := range service.SchemaChanges {
		if change.ID == id {
			return SuggestedChange{ID: id, Kind: change.Kind, Entity: change.Entity, Field: change.Field, From: change.From, Phase: phase}
		}
	}
	return SuggestedChange{ID: id, Phase: phase}
}

func changeEntity(service *types.ServiceDeclaration, id string) string {
	for _, change := range service.SchemaChanges {
		if change.ID == id {
			return change.Entity
		}
	}
	return ""
}

// phaseOf gives the phase of a schema change, the phase of its last step, or "" when it has no step.
func phaseOf(service *types.ServiceDeclaration, id string) string {
	phase := ""
	for _, step := range service.SchemaHistory {
		if step.Change == id {
			phase = step.Phase
		}
	}
	return phase
}

// storedField is the part of a declared field that the table holds: the column's type, its length and numeric
// bounds, its values, whether it can be NULL, its default, its uniqueness and its reference. A pattern stays with
// request validation, so it is not part of it. A field whose old shape a schema change does not state, the old
// column of a retype or of a drop, is loose: only its type is known.
type storedField struct {
	Name  string
	Shape fieldShape
	Loose bool
}

type fieldShape struct {
	Type            types.FieldType
	MinLength       *int
	MaxLength       *int
	Min             *float64
	Max             *float64
	Unique          bool
	UniqueComposite []string
	Optional        bool
	Default         any
	Values          []string
	To              string
	// Secret and CompareOnly are the stored form of a secret field: sealed bytes, or an Argon2id hash (decision
	// ST-DECL-Q44), so a change of either changes what the column holds.
	Secret, CompareOnly bool
	// Unsearched tells that a public string field of a listed entity has no search index: it is out of the search
	// (types.Field.Unsearched, decision ST-DECL-Q50). Only a relax with the item searchable takes the index away, and
	// no schema change builds it (ST-GEN-INV40).
	Unsearched bool
}

func shapeOf(field types.Field) fieldShape {
	return fieldShape{Type: field.Type, MinLength: field.MinLength, MaxLength: field.MaxLength, Min: field.Min, Max: field.Max,
		Unique: field.Unique, UniqueComposite: field.UniqueComposite,
		Optional: field.Optional, Default: field.Default, Values: field.Values, To: field.To,
		Secret: field.Secret() && !field.ClearStored, CompareOnly: field.Secret() && !field.ClearStored && field.CompareOnly,
		Unsearched: field.Public() && field.Unsearched()}
}

// storedEntity is the stored shape of one entity: its fields in the order of the declaration, the declared
// invariants of kind unique on it, and the settings of the entity that change its table: its tenant and its kind; the
// parent of its tree, or empty; and whether its rows can go to the trash and to the archive, without keep_for, which is
// not in the table. A loose entity is one that a drop removed: only its name is known.
type storedEntity struct {
	Name     string
	Fields   []storedField
	Uniques  []storedUnique
	Settings string
	Tree     string
	Trash    bool
	Archive  bool
	Loose    bool
	// Listed tells that a collection lists the entity, so that its searched fields have search indexes: only then
	// does a field out of the search differ in its stored shape (fieldShape.Unsearched). A change of the lists has
	// its own fault (collectionIndexFaults, generatedBaselines).
	Listed bool
}

// storedUnique is a declared invariant of kind unique: its name, its columns and its condition.
type storedUnique struct {
	Name, By, Where string
}

// entitySettings gives the settings of an entity that change its table, with the defaults written out. The settings
// of the removed store, such as versioned, change no table, so a head can take them out of its declaration.
func entitySettings(entity types.Entity) string {
	tenant, kind := entity.Tenant, entity.Kind
	if tenant == "" {
		tenant = "owned"
	}
	if kind == "" {
		kind = "data"
	}
	return fmt.Sprintf("tenant %s, kind %s", tenant, kind)
}

// treeFault refuses a tree of the entity that differs from the one of the base (ST-DECL-INV118, ST-SUP-RC01-OC59): the
// table of a tree has the column types.TreeRemovedColumn and the tree index, which a tree step adds to a table with
// rows, and which no step drops or moves yet.
func treeFault(old, entity *storedEntity) (BaseFault, bool) {
	fault := BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Field: entity.Tree}
	switch {
	case old.Tree == entity.Tree:
		return fault, false
	case old.Tree == "":
		fault.Message = fmt.Sprintf("the head makes %s a tree by %s, which no schema step declares; the tables of the release that runs now have rows, so declare a tree step, which adds the column and the index of the tree and checks the rows", entity.Name, entity.Tree)
		fault.Declare = []SuggestedChange{{ID: kebab(entity.Name) + "-tree", Kind: "tree", Entity: entity.Name, Field: entity.Tree, Phase: "expand"}}
	case entity.Tree == "":
		fault.Field = old.Tree
		fault.Message = fmt.Sprintf("the head takes the tree by %s from %s, and no schema step drops the column and the index of a tree yet; keep the tree, and take its operations (%s) from the collections over %s so that no caller uses it", old.Tree, entity.Name, strings.Join(treeOperations(), ", "), entity.Name)
	default:
		fault.Message = fmt.Sprintf("the head moves the tree of %s from the parent %s to %s, and no schema step moves the index of a tree yet; keep the parent %s", entity.Name, old.Tree, entity.Tree, old.Tree)
	}
	return fault, true
}

// markFaults refuses a trash or an archive of the entity that differs from the one of the base (ST-DECL-INV128,
// ST-SUP-RC01-OC60): the table of the setting has the columns and the indexes of its mark, which a schema change of the
// kind trash or archive gives to a table with rows, and one of the kind untrash or unarchive takes away when no row has
// the mark.
func markFaults(old, entity *storedEntity) []BaseFault {
	var faults []BaseFault
	differs := func(setting string, had, has bool, gives, takes string) {
		if had == has {
			return
		}
		kind, message := setting, fmt.Sprintf("the head gives %s the setting %s, which no schema step declares; the tables of the release that runs now have rows, so declare %s step, which %s", entity.Name, setting, article(setting), gives)
		if had {
			kind = "un" + setting
			message = fmt.Sprintf("the head takes the setting %s from %s, which no schema step declares; %s, so declare %s step, which waits while a row has the mark, says how many, and then takes the columns away. First release a version in which no collection has the operation %s and no command calls it", setting, entity.Name, takes, article(kind), setting)
		}
		faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Field: setting, Message: message,
			Declare: []SuggestedChange{{ID: kebab(entity.Name) + "-" + kind, Kind: kind, Entity: entity.Name, Phase: "expand"}}})
	}
	differs("trash", old.Trash, entity.Trash, "adds the columns of the mark and builds the unique indexes that do not count a row in the trash", "a row in the trash would come back to life for everybody")
	differs("archive", old.Archive, entity.Archive, "adds the columns and the index of the mark", "an archived row would be in each list and could be written again")
	return faults
}

// article gives the word with a or an before it.
func article(word string) string {
	if strings.ContainsRune("aeiou", rune(word[0])) {
		return "an " + word
	}
	return "a " + word
}

// untrashFaults refuses a new step of a change of the kind untrash or unarchive while a collection of the base still has
// the operation that sets the mark (ST-SUP-RC01-OC60): the release that runs now could mark a row after the step
// counted them, and the head does not know the mark.
func untrashFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	for _, change := range takenMarks(base, head) {
		mark, _, _ := change.Mark()
		var collections []string
		for _, c := range base.Collections {
			if c.Entity == change.Entity && slices.Contains(c.Operations, mark) {
				collections = append(collections, c.Name)
			}
		}
		if len(collections) > 0 {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: change.Entity, Field: string(mark), Message: fmt.Sprintf("the schema change %s takes the setting %s from %s, but the release that runs now has the operation %s in the collections %s, so a person could mark a row while the step runs; first release a version that keeps the setting and does not have this operation, bring the marked rows back or delete them, and then declare the change",
				change.ID, mark, change.Entity, mark, strings.Join(collections, ", "))})
		}
	}
	return faults
}

// takenMarks gives each change of the kind untrash or unarchive with a step that the base does not have.
func takenMarks(base, head *types.ServiceDeclaration) []types.SchemaChange {
	var taken []types.SchemaChange
	for _, change := range head.SchemaChanges {
		if _, gives, ok := change.Mark(); ok && !gives && slices.ContainsFunc(newSteps(base, head), func(s types.SchemaStep) bool { return s.Change == change.ID }) {
			taken = append(taken, change)
		}
	}
	return taken
}

// newSteps gives the steps of the schema history of the head after the ones of the base.
func newSteps(base, head *types.ServiceDeclaration) []types.SchemaStep {
	return head.SchemaHistory[min(len(base.SchemaHistory), len(head.SchemaHistory)):]
}

// UntrashRule is the rule that a warning of untrashWarnings names.
const UntrashRule = "ST-SUP-RC01-OC60"

// untrashWarnings warns of each command and worker of the base that writes an entity from which a new step takes a mark
// (ST-SUP-RC01-OC60). The declaration does not tell whether its code sets the mark, so the check cannot refuse it: most
// commands do not, and a refusal would never end. The step itself takes care that no such code sets a mark after it
// counted the rows.
func untrashWarnings(base, head *types.ServiceDeclaration) []BaseWarning {
	var warnings []BaseWarning
	for _, change := range takenMarks(base, head) {
		mark, _, _ := change.Mark()
		var writers []string
		for _, c := range base.Commands {
			if slices.Contains(c.Writes, change.Entity) {
				writers = append(writers, "the command "+c.Name)
			}
		}
		for _, w := range base.Workers {
			if slices.Contains(w.Writes, change.Entity) {
				writers = append(writers, "the worker "+w.Name)
			}
		}
		if len(writers) > 0 && slices.ContainsFunc(newSteps(base, head), func(s types.SchemaStep) bool { return s.Change == change.ID && s.Phase == "expand" }) {
			warnings = append(warnings, BaseWarning{Rule: UntrashRule, Entity: change.Entity, Field: string(mark), Stores: []OldCopy{},
				Message: fmt.Sprintf("the schema change %s takes the setting %s from %s, and in the release that runs now %s can write it. The check does not see whether this code calls %s: if it does, first release a version that does not, because after the step such a call fails", change.ID, mark, change.Entity, strings.Join(writers, ", "), map[types.Operation]string{types.OpTrash: "Trash", types.OpArchive: "Archive"}[mark])})
		}
	}
	return warnings
}

func treeOperations() []string {
	names := make([]string, len(types.TreeOperations))
	for i, op := range types.TreeOperations {
		names[i] = string(op)
	}
	return names
}

func (e *storedEntity) field(name string) int {
	return slices.IndexFunc(e.Fields, func(f storedField) bool { return f.Name == name })
}

// shapeAt gives the stored shape of a declaration with each schema change undone whose expand step is at the
// position from of the schema history or after it, last step first: from 0 gives the baseline, with every step
// undone. An add removes its field or entity, a retype gives its field its From
// type, a require removes its field, a drop brings back its field or entity, a unique removes its invariant or takes
// the unique off its field (types.WithoutUnique), a tree takes the tree off its entity, a trash and an archive take the
// setting off it and an untrash and an unarchive give it back, and a
// relax gives its field what it was before the change (types.SchemaChange.RelaxedFrom). A relax that does not relax
// its field is not undone, so the shape before it differs from the base, and relaxFaults names the reason.
func shapeAt(service *types.ServiceDeclaration, from int) []*storedEntity {
	var entities []*storedEntity
	stored := func(entity types.Entity) *storedEntity {
		stored := &storedEntity{Name: entity.Name, Settings: entitySettings(entity), Trash: entity.Trash != nil, Archive: entity.Archive}
		if entity.Tree != nil {
			stored.Tree = entity.Tree.Parent
		}
		for _, field := range entity.Fields {
			stored.Fields = append(stored.Fields, storedField{Name: field.Name, Shape: shapeOf(field)})
		}
		for _, invariant := range service.Invariants {
			if invariant.Kind == "unique" && invariant.On == entity.Name {
				stored.Uniques = append(stored.Uniques, storedUnique{Name: invariant.Name, By: strings.Join(invariant.By, ", "), Where: invariant.Where})
			}
		}
		return stored
	}
	for _, entity := range service.Entities {
		entities = append(entities, stored(entity))
	}
	find := func(name string) int {
		return slices.IndexFunc(entities, func(e *storedEntity) bool { return e.Name == name })
	}
	for _, change := range undoOrder(service, from) {
		at := find(change.Entity)
		if change.Kind == "drop" && change.Field == "" {
			// The entity that a drop removes stays declared with dropped_by, as it was (ST-GEN-Q47).
			if at < 0 {
				if dropped := slices.IndexFunc(service.DroppedEntities, func(e types.Entity) bool { return e.Name == change.Entity }); dropped >= 0 {
					entities = append(entities, stored(service.DroppedEntities[dropped]))
				} else {
					entities = append(entities, &storedEntity{Name: change.Entity, Loose: true})
				}
			}
			continue
		}
		if change.Kind == "add" && change.Field == "" {
			if at >= 0 {
				entities = slices.Delete(entities, at, at+1)
			}
			continue
		}
		if at < 0 {
			continue
		}
		entity := entities[at]
		field := entity.field(change.Field)
		switch change.Kind {
		case "add", "require":
			if field >= 0 {
				entity.Fields = slices.Delete(entity.Fields, field, field+1)
			}
		case "retype":
			if field >= 0 {
				// The loose shape keeps the secret form of the field, so a retype never moves a value between the
				// clear, sealed and hashed forms unseen (security re-review of PR #441, N3).
				now := entity.Fields[field].Shape
				entity.Fields[field].Shape = fieldShape{Type: types.FieldType(change.From), Secret: now.Secret, CompareOnly: now.CompareOnly}
				entity.Fields[field].Loose = true
			}
		case "drop":
			if field >= 0 {
				break
			}
			// The Definition of a drop gives the field in full and its place (ST-DECL-EN21); one that cannot be read
			// gives a loose field of its type, which checking refuses.
			dropped, reason := gen.DropDefinition(change.Definition)
			if reason != "" {
				entity.Fields = append(entity.Fields, storedField{Name: change.Field, Shape: fieldShape{Type: definitionType(change.Definition)}, Loose: true})
				break
			}
			place := 0
			if !dropped.First {
				place = len(entity.Fields)
				if after := entity.field(dropped.After); after >= 0 {
					place = after + 1
				}
			}
			entity.Fields = slices.Insert(entity.Fields, place, storedField{Name: change.Field, Shape: shapeOf(dropped.Field)})
		case "seal":
			// A seal is undone by giving the field its clear form (ST-SUP-RC01-OC49, ST-DECL-INV102).
			if field >= 0 {
				entity.Fields[field].Shape.Secret, entity.Fields[field].Shape.CompareOnly = false, false
			}
		case "tree":
			entity.Tree = ""
		case "trash", "untrash":
			entity.Trash = change.Kind == "untrash"
		case "archive", "unarchive":
			entity.Archive = change.Kind == "unarchive"
		case types.FollowsKind, types.UnfollowsKind:
			// followsFaults compares the references themselves.
		case "unique":
			if change.UniqueOfField(service.Entities) {
				// A unique of a field is undone by taking its unique off the field and its group (ST-GEN-INV33,
				// ST-GEN-Q48).
				if field >= 0 && !entity.Fields[field].Loose {
					group := entity.Fields[field].Shape.UniqueComposite
					for i := range entity.Fields {
						if i == field || (len(group) > 0 && slices.Equal(entity.Fields[i].Shape.UniqueComposite, group)) {
							if i == field {
								entity.Fields[i].Shape.Unique = false
							}
							entity.Fields[i].Shape.UniqueComposite = nil
						}
					}
				}
				break
			}
			entity.Uniques = slices.DeleteFunc(entity.Uniques, func(unique storedUnique) bool { return unique.Name == change.Field })
		case "relax":
			if field >= 0 && !entity.Fields[field].Loose {
				if before, reason := change.RelaxedFrom(fieldOf(entity.Fields[field])); reason == "" {
					// fieldOf gives no sensitivity, and the relax keeps the one of the declared field.
					entity.Fields[field].Shape = shapeOf(before)
					entity.Fields[field].Shape.Unsearched = before.Unsearched() && fieldPublic(service, change.Entity, change.Field)
				}
			}
		}
	}
	// A field of an entity that no collection lists has no search index, in or out of the search (ST-SUP-RP11-LC20).
	for _, entity := range entities {
		entity.Listed = listed(service, entity.Name)
	}
	return entities
}

// listed tells whether a collection of the declaration lists the entity.
func listed(service *types.ServiceDeclaration, entity string) bool {
	return slices.ContainsFunc(service.Collections, func(c types.Collection) bool {
		return c.Entity == entity && c.Lists()
	})
}

// fieldPublic tells whether the declared field, by its declared name or its column, is of the sensitivity public.
func fieldPublic(service *types.ServiceDeclaration, entity, name string) bool {
	for _, e := range append(slices.Clone(service.Entities), service.DroppedEntities...) {
		if e.Name != entity {
			continue
		}
		for _, f := range e.Fields {
			if f.Name == name || f.ColumnName() == name {
				return f.Public()
			}
		}
	}
	return true
}

// definitionType reads the type of a dropped field from its Definition, [name:] type[, constraint value]....
func definitionType(definition string) types.FieldType {
	head, _, _ := strings.Cut(definition, ",")
	if _, typ, named := strings.Cut(head, ":"); named {
		head = typ
	}
	return types.FieldType(strings.TrimSpace(head))
}

// undoOrder gives the schema changes to undo, in the order that undoes them: each change whose expand step is at
// the position from or after it, the change whose expand step is last first. A change with no step, which checking
// refuses, is undone before all, unless from is past the end of the schema history.
func undoOrder(service *types.ServiceDeclaration, from int) []types.SchemaChange {
	position := map[string]int{}
	for i, step := range service.SchemaHistory {
		if _, seen := position[step.Change]; !seen {
			position[step.Change] = i
		}
	}
	var changes []types.SchemaChange
	for _, change := range service.SchemaChanges {
		at, stepped := position[change.ID]
		if (stepped && at >= from) || (!stepped && from <= len(service.SchemaHistory)) {
			changes = append(changes, change)
		}
	}
	slices.SortStableFunc(changes, func(a, b types.SchemaChange) int {
		pa, oka := position[a.ID]
		pb, okb := position[b.ID]
		switch {
		case !oka && !okb:
			return 0
		case !oka:
			return -1
		case !okb:
			return 1
		}
		return pb - pa
	})
	return changes
}

// kebab gives a name in lower kebab case, as a schema change ID takes it.
func kebab(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// baselineFaults compares a stored shape of the head with one of the base, entity by entity and field by field,
// and gives one fault for each change that no schema step declares, with the schema change to declare. A change to
// the settings of an entity's table, or to a unique invariant under its name, has no schema change that makes it
// safe.
func baselineFaults(ids identities, base, head []*storedEntity) []BaseFault {
	var faults []BaseFault
	byName := func(entities []*storedEntity, name string) *storedEntity {
		for _, entity := range entities {
			if entity.Name == name {
				return entity
			}
		}
		return nil
	}
	// An entity that is gone comes before the new ones: when it only has a new name, its fault tells the one remedy, and
	// the faults of the new entity ask for steps that would make a second, empty table.
	for _, entity := range base {
		if byName(head, entity.Name) == nil {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Message: fmt.Sprintf("the head has no entity with the id %s, which no schema step declares; the release that runs now still reads and writes its table. %s. To remove the entity and its rows, keep it and its collections as they are, with dropped_by: %s-drop; %s", ids.named("", entity.Name), ids.keepID("", entity.Name), kebab(entity.Name), dropLoss),
				Declare: []SuggestedChange{{ID: kebab(entity.Name) + "-drop", Kind: "drop", Entity: entity.Name, Needs: "the entity kept with dropped_by", Phase: "expand"}}})
		}
	}
	for _, entity := range head {
		old := byName(base, entity.Name)
		if old == nil {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Message: fmt.Sprintf("the head adds the entity %s, which no schema step declares; every change after the first release is a declared schema step, so declare it, or run stego apply, which writes the add step", entity.Name),
				Declare: []SuggestedChange{{ID: "add-" + kebab(entity.Name), Kind: "add", Entity: entity.Name, Phase: "expand"}}})
			continue
		}
		if old.Loose || entity.Loose {
			continue
		}
		if old.Settings != entity.Settings {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Message: fmt.Sprintf("the head changes the table settings of %s from %s to %s; the release that runs now reads and writes the table as it is, and no schema change moves these settings, so keep them, or add a new entity", entity.Name, old.Settings, entity.Settings)})
		}
		if fault, differs := treeFault(old, entity); differs {
			faults = append(faults, fault)
		}
		faults = append(faults, markFaults(old, entity)...)
		faults = append(faults, fieldFaults(ids, old, entity)...)
		for _, unique := range entity.Uniques {
			at := slices.IndexFunc(old.Uniques, func(u storedUnique) bool { return u.Name == unique.Name })
			switch {
			case at < 0:
				faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Field: unique.Name, Message: fmt.Sprintf("the head declares the invariant %s of kind unique on %s, which no schema step declares; rows of the base can break it, so declare a unique change, whose backfill counts the duplicate groups", unique.Name, entity.Name),
					Declare: []SuggestedChange{{ID: kebab(entity.Name) + "-" + kebab(unique.Name) + "-unique", Kind: "unique", Entity: entity.Name, Field: unique.Name, Phase: "expand"}}})
			case old.Uniques[at] != unique:
				faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Field: unique.Name, Message: fmt.Sprintf("the head changes the invariant %s of kind unique on %s from by [%s] where %q to by [%s] where %q; a unique invariant of the base stays as it is, so keep it and declare a new invariant with its own unique change", unique.Name, entity.Name, old.Uniques[at].By, old.Uniques[at].Where, unique.By, unique.Where)})
			}
		}
	}
	for _, entity := range base {
		now := byName(head, entity.Name)
		if now != nil && !now.Loose && !entity.Loose {
			for _, unique := range entity.Uniques {
				if !slices.ContainsFunc(now.Uniques, func(u storedUnique) bool { return u.Name == unique.Name }) {
					faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Field: unique.Name, Message: fmt.Sprintf("the head removes or changes the invariant %s of kind unique on %s, which the base declares; a unique invariant of the base stays as it is, so keep it", unique.Name, entity.Name)})
				}
			}
		}
	}
	return faults
}

// fieldFaults compares the fields of one entity in the base's and the head's baselines. A field of the base that
// the head does not have is gone, also when a new field has its shape: the fault tells first to write its ID on the line
// of its new name, then names the drop and what it deletes, and the add or require of each new field. A field whose
// shape changes is a retype. A new field that is optional or has a default is an add, and a new required field with
// no default is a require.
func fieldFaults(ids identities, base, head *storedEntity) []BaseFault {
	var faults []BaseFault
	var added []storedField
	for _, field := range head.Fields {
		if base.field(field.Name) < 0 {
			added = append(added, field)
		}
	}
	var dropped []storedField
	for _, field := range base.Fields {
		at := head.field(field.Name)
		if at < 0 {
			dropped = append(dropped, field)
			continue
		}
		now := head.Fields[at]
		if !base.Listed || !head.Listed {
			// With no list on either side no search index tells the two apart (ST-GEN-INV40).
			now.Shape.Unsearched = field.Shape.Unsearched
		}
		if field.Shape.Secret != now.Shape.Secret || field.Shape.CompareOnly != now.Shape.CompareOnly {
			// The column of a secret holds its sealed bytes or its hash: a move between the clear, sealed and hashed
			// forms rewrites each row. A seal moves a field in clear, with no other change, to its sealed column
			// (ST-SUP-RC01-OC49, ST-DECL-INV102); no schema change moves a field the other way, or to a hash (security
			// review of PR #441, L1).
			clearForm := field.Shape
			clearForm.Secret, clearForm.CompareOnly = true, false
			if !field.Shape.Secret && now.Shape.Secret && !now.Shape.CompareOnly && !field.Loose && !now.Loose && reflect.DeepEqual(clearForm, now.Shape) {
				faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: head.Name, Field: field.Name, Message: fmt.Sprintf("the head stores %s.%s sealed, which the base stores in clear, and no schema step declares it; the release that runs now reads and writes the clear column, so declare a seal step for %s, which adds the sealed column, seals each row and drops the clear column at its contract step", head.Name, field.Name, field.Name),
					Declare: []SuggestedChange{{ID: kebab(head.Name) + "-" + kebab(field.Name) + "-seal", Kind: "seal", Entity: head.Name, Field: field.Name, Needs: "from: the sensitivity of the field in the base, public or pii, or secret when the generator of the base stored the secret field in clear", Phase: "expand"}}})
				continue
			}
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: head.Name, Field: field.Name, Message: fmt.Sprintf("the head changes the secret form of %s.%s (sensitivity secret or compare_only), which changes what its column holds; only a seal moves a field, with no other change, from the clear form to a readable secret (ST-SUP-RC01-OC49), so keep the form that the base stores, or add a new secret field and drop this one: %s", head.Name, field.Name, copyFirst)})
			continue
		}
		if field.Loose || now.Loose {
			if field.Shape.Type == now.Shape.Type {
				continue
			}
		} else if reflect.DeepEqual(field.Shape, now.Shape) {
			continue
		}
		if definition, ok := relaxDefinition(field.Shape, now.Shape); ok && !field.Loose && !now.Loose {
			// A relax changes the field in place (decision on finding F12, owner, 2026-11-13).
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: head.Name, Field: field.Name, Message: fmt.Sprintf("the head relaxes %s.%s from %s in place, which no schema step declares; declare a relax with the definition %s", head.Name, field.Name, definitionOf(field.Shape), definition),
				Declare: []SuggestedChange{{ID: kebab(head.Name) + "-" + kebab(field.Name) + "-relax", Kind: "relax", Entity: head.Name, Field: field.Name, Needs: "the definition " + definition, Phase: "expand"}}})
			continue
		}
		if made := field.Shape; !field.Loose && !now.Loose && !madeUnique(field.Shape) && madeUnique(now.Shape) {
			// A field of the base that the head makes unique, or puts in a unique_composite, with no other change, is
			// a unique of a field (ST-GEN-Q48).
			made.Unique, made.UniqueComposite = now.Shape.Unique, now.Shape.UniqueComposite
			if reflect.DeepEqual(made, now.Shape) {
				faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: head.Name, Field: field.Name, Message: fmt.Sprintf("the head makes %s.%s unique, which no schema step declares; the rows of the base can hold one value twice, so declare a unique of the field, whose index migration builds the unique index and stops the migration job while two rows hold one value", head.Name, field.Name),
					Declare: []SuggestedChange{{ID: kebab(head.Name) + "-" + kebab(field.Name) + "-unique", Kind: "unique", Entity: head.Name, Field: field.Name, Phase: "expand"}}})
				continue
			}
		}
		if field.Shape.Type == now.Shape.Type {
			// Only a relax changes the constraints of a field that keeps its type: a longer max_length, more enum
			// values, a new default or an optional field. A narrowing is no schema change.
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: head.Name, Field: field.Name, Message: fmt.Sprintf("the head changes the stored shape of %s.%s from %s and keeps its type, which no schema step declares; a relax only makes a max_length longer, adds enum values, gives a default to a field with none or makes a field optional, so keep the other constraints, or add a new field with the new constraints and drop this one: %s", head.Name, field.Name, definitionOf(field.Shape), copyFirst)})
			continue
		}
		faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: head.Name, Field: field.Name, Message: fmt.Sprintf("the head changes the stored shape of %s.%s from %s, which no schema step declares; a new column takes the new shape, and the release that runs now keeps the old one", head.Name, field.Name, definitionOf(field.Shape)),
			Declare: []SuggestedChange{{ID: kebab(head.Name) + "-" + kebab(field.Name) + "-retype", Kind: "retype", Entity: head.Name, Field: field.Name, From: string(field.Shape.Type), Needs: "a conversion and an inverse conversion", Phase: "expand"}}})
	}
	addition := func(field storedField) SuggestedChange {
		if field.Shape.Secret {
			// A fill value of a secret would be clear text in the declaration and raw bytes in its column: a new
			// secret field is optional and comes with an add (ST-DECL-INV101, security re-review of PR #441, N2).
			return SuggestedChange{ID: "add-" + kebab(head.Name) + "-" + kebab(field.Name), Kind: "add", Entity: head.Name, Field: field.Name, Needs: "the field optional, because a secret field takes no fill value", Phase: "expand"}
		}
		if field.Shape.Optional || field.Shape.Default != nil {
			return SuggestedChange{ID: "add-" + kebab(head.Name) + "-" + kebab(field.Name), Kind: "add", Entity: head.Name, Field: field.Name, Phase: "expand"}
		}
		return SuggestedChange{ID: kebab(head.Name) + "-" + kebab(field.Name) + "-require", Kind: "require", Entity: head.Name, Field: field.Name, Needs: "a fill value", Phase: "expand"}
	}
	for i, field := range dropped {
		// The Definition of a drop also gives the place of the field, as the entity is at the step of the drop
		// (ST-DECL-EN21): after the nearest field before it in the base that the head keeps, or first. So the drops
		// of one entity, declared in the order of these faults, each give back their field in its place.
		place := ", first"
		for at := base.field(field.Name) - 1; at >= 0; at-- {
			if head.field(base.Fields[at].Name) >= 0 {
				place = ", after " + base.Fields[at].Name
				break
			}
		}
		declare := []SuggestedChange{{ID: kebab(head.Name) + "-" + kebab(field.Name) + "-drop", Kind: "drop", Entity: head.Name, Field: field.Name, Needs: "the Definition " + definitionOf(field.Shape) + place, Phase: "expand"}}
		message := fmt.Sprintf("the head has no field of %s with the id %s, which no schema step declares; the release that runs now still reads and writes the column %s", head.Name, ids.named(head.Name, field.Name), field.Name)
		if i == 0 && len(added) > 0 {
			var names []string
			for _, field := range added {
				declare = append(declare, addition(field))
				names = append(names, field.Name)
			}
			message += fmt.Sprintf(". The head also adds %s, which no schema step declares either", strings.Join(names, ", "))
			added = nil
		}
		message += ". " + ids.keepID(head.Name, field.Name) + ". To remove the field and its values, declare the drop; " + dropLoss
		faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: head.Name, Field: field.Name, Message: message, Declare: declare})
	}
	for _, field := range added {
		suggested := addition(field)
		message := fmt.Sprintf("the head adds %s.%s, which no schema step declares; every change after the first release is a declared schema step, so declare it, or run stego apply, which writes the add step", head.Name, field.Name)
		if suggested.Kind == "require" {
			message = fmt.Sprintf("the head adds the required field %s.%s with no default, which no schema step declares; the rows of the base have no value for it and the release that runs now writes none, so declare a require with a fill value", head.Name, field.Name)
		}
		faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: head.Name, Field: field.Name, Message: message, Declare: []SuggestedChange{suggested}})
	}
	return faults
}

// madeUnique tells whether a stored field is unique or in a unique_composite.
func madeUnique(shape fieldShape) bool { return shape.Unique || len(shape.UniqueComposite) > 0 }

// definitionOf gives a field's shape as the Definition of a drop takes it, such as string, max_length 255.
func definitionOf(shape fieldShape) string {
	return string(shape.Type) + definitionConstraints(shape)
}

func definitionConstraints(shape fieldShape) string {
	var parts []string
	if shape.MinLength != nil {
		parts = append(parts, fmt.Sprintf("min_length %d", *shape.MinLength))
	}
	if shape.MaxLength != nil {
		parts = append(parts, fmt.Sprintf("max_length %d", *shape.MaxLength))
	}
	if shape.Min != nil {
		parts = append(parts, fmt.Sprintf("min %v", *shape.Min))
	}
	if shape.Max != nil {
		parts = append(parts, fmt.Sprintf("max %v", *shape.Max))
	}
	if len(shape.Values) > 0 {
		parts = append(parts, "values "+strings.Join(shape.Values, " "))
	}
	if shape.Unique {
		parts = append(parts, "unique")
	}
	if shape.Optional {
		parts = append(parts, "optional")
	}
	if shape.Default != nil {
		parts = append(parts, fmt.Sprintf("default %v", shape.Default))
	}
	if len(parts) == 0 {
		return ""
	}
	return ", " + strings.Join(parts, ", ")
}

// RelaxRuntimeVersion is the first runtime library version whose schema check accepts the relaxed forms of a column
// that the relax step marks (ST-SUP-RP15-LC04; decision on finding F12, owner, 2026-11-13).
const RelaxRuntimeVersion = "v0.108.0"

// relaxRuntimeFaults refuses a head with a new relax step when the record at the base pins a runtime library before
// RelaxRuntimeVersion, or none: the schema check of that release refuses the relaxed column, so its migration job
// refuses the database after the step. The fault names the runtime version to deploy first (ST-GEN-INV36; decision
// on finding F11, orchestrator under the owner's delegation, 2026-11-13). A base with no postgres-adapter has no
// schema check of its tables.
func relaxRuntimeFaults(applied *AppliedState, base, head *types.ServiceDeclaration) []BaseFault {
	if _, pinned := applied.Components["postgres-adapter"]; !pinned {
		return nil
	}
	version := ""
	if applied.Archetype != nil && applied.Archetype.Runtime != nil {
		version = applied.Archetype.Runtime.Version
	}
	if semver.IsValid(version) && semver.Compare(version, RelaxRuntimeVersion) >= 0 {
		return nil
	}
	kinds := map[string]string{}
	for _, change := range head.SchemaChanges {
		kinds[change.ID] = change.Kind
	}
	for _, step := range head.SchemaHistory[min(len(base.SchemaHistory), len(head.SchemaHistory)):] {
		kind := kinds[step.Change]
		if kind != "relax" && (kind != "drop" || step.Phase != "expand") {
			continue
		}
		pinned := version
		if pinned == "" {
			pinned = "no runtime library"
		}
		// A drop at expand drops the NOT NULL of the old column and gives it a default in the relaxed form, and the
		// release before reports itself for its contract step (ST-SUP-RC01-OC34), which a runtime from
		// RelaxRuntimeVersion accepts.
		return []BaseFault{{Rule: StepLedgerRule, Entity: changeEntity(head, step.Change), Message: fmt.Sprintf(
			"the base runs %s, whose schema check refuses the column that the %s %s changes in place, so its migration job refuses the database after the step; deploy a release with the runtime library %s or later, with no new schema step, first", pinned, kind, step.Change, RelaxRuntimeVersion)}}
	}
	return nil
}

// UniqueRuntimeVersion is the first runtime library version whose schema check accepts the unique index of a unique
// of a field on columns that its manifest lists (ST-SUP-RP15-LC01, ST-GEN-Q48).
const UniqueRuntimeVersion = "v0.183.0"

// uniqueRuntimeFaults refuses a head with a new unique step of a field when the record at the base pins a runtime
// library before UniqueRuntimeVersion, or none: the schema check of that release refuses the unique index of the
// step, so its pods cannot restart after the step's index migration. The fault names the runtime version to deploy
// first (ST-GEN-INV36, ST-GEN-Q48). A base with no postgres-adapter has no schema check of its tables.
func uniqueRuntimeFaults(applied *AppliedState, base, head *types.ServiceDeclaration) []BaseFault {
	if _, pinned := applied.Components["postgres-adapter"]; !pinned {
		return nil
	}
	version := ""
	if applied.Archetype != nil && applied.Archetype.Runtime != nil {
		version = applied.Archetype.Runtime.Version
	}
	if semver.IsValid(version) && semver.Compare(version, UniqueRuntimeVersion) >= 0 {
		return nil
	}
	for _, step := range head.SchemaHistory[min(len(base.SchemaHistory), len(head.SchemaHistory)):] {
		at := slices.IndexFunc(head.SchemaChanges, func(c types.SchemaChange) bool { return c.ID == step.Change })
		if at < 0 || !head.SchemaChanges[at].UniqueOfField(head.Entities) {
			continue
		}
		pinned := version
		if pinned == "" {
			pinned = "no runtime library"
		}
		return []BaseFault{{Rule: StepLedgerRule, Entity: changeEntity(head, step.Change), Message: fmt.Sprintf(
			"the base runs %s, whose schema check refuses the unique index that the unique %s builds on columns that it has, so its pods cannot restart after the step's index migration; deploy a release with the runtime library %s or later, with no new schema step, first", pinned, step.Change, UniqueRuntimeVersion)}}
	}
	return nil
}

// IndexRuntimeVersion is the first runtime library version whose schema check accepts the prefix index of an index
// step on a table that its manifest lists, in its exact form (ST-SUP-RP15-LC01, ST-SUP-RC01-OC55; security review
// sec-73).
const IndexRuntimeVersion = "v0.220.0"

// indexRuntimeFaults refuses a head with a new index step when the record at the base pins a runtime library before
// IndexRuntimeVersion, or none: the schema check of that release refuses the prefix index of the step, an index with
// an expression that its manifest does not name, so its pods cannot restart after the step's index migration. The
// fault names the runtime version to deploy first (ST-GEN-INV36). A base with no postgres-adapter has no schema check
// of its tables.
func indexRuntimeFaults(applied *AppliedState, base, head *types.ServiceDeclaration) []BaseFault {
	if _, pinned := applied.Components["postgres-adapter"]; !pinned {
		return nil
	}
	version := ""
	if applied.Archetype != nil && applied.Archetype.Runtime != nil {
		version = applied.Archetype.Runtime.Version
	}
	if semver.IsValid(version) && semver.Compare(version, IndexRuntimeVersion) >= 0 {
		return nil
	}
	for _, step := range head.SchemaHistory[min(len(base.SchemaHistory), len(head.SchemaHistory)):] {
		at := slices.IndexFunc(head.SchemaChanges, func(c types.SchemaChange) bool { return c.ID == step.Change })
		if at < 0 || head.SchemaChanges[at].Kind != "index" {
			continue
		}
		pinned := version
		if pinned == "" {
			pinned = "no runtime library"
		}
		return []BaseFault{{Rule: StepLedgerRule, Entity: changeEntity(head, step.Change), Message: fmt.Sprintf(
			"the base runs %s, whose schema check refuses the prefix index that the index %s builds, so its pods cannot restart after the step's index migration; deploy a release with the runtime library %s or later, with no new schema step, first", pinned, step.Change, IndexRuntimeVersion)}}
	}
	return nil
}

// MarksRuntimeVersion is the first runtime library version whose schema check accepts what a step of the trash or the
// archive adds to a table (ST-SUP-RC01-OC60): the indexes with a condition on a mark, the function of a sum_limit that
// does not count a row in the trash, and the CHECK of an untrash or an unarchive. The bump that releases it sets it to
// its own version, with no v before it: the next run of scripts/runtime-bump.sh refuses a Go source that still names the
// version before as "vX.Y.Z".
const MarksRuntimeVersion = "0.271.0"

// marksRuntimeFaults refuses a head with a new step of the trash or the archive when the record at the base pins a
// runtime library before version first, or none: the schema check of that release refuses the indexes of the step, so
// its pods cannot restart after it. The fault names the runtime version to deploy first (ST-GEN-INV36). A base with no
// postgres-adapter has no schema check of its tables.
func marksRuntimeFaults(applied *AppliedState, base, head *types.ServiceDeclaration, first string) []BaseFault {
	if _, pinned := applied.Components["postgres-adapter"]; !pinned {
		return nil
	}
	version := "no runtime library"
	if applied.Archetype != nil && applied.Archetype.Runtime != nil && applied.Archetype.Runtime.Version != "" {
		version = applied.Archetype.Runtime.Version
	}
	if semver.IsValid(version) && semver.Compare(version, first) >= 0 {
		return nil
	}
	for _, step := range newSteps(base, head) {
		at := slices.IndexFunc(head.SchemaChanges, func(c types.SchemaChange) bool { return c.ID == step.Change })
		if at < 0 {
			continue
		}
		if _, _, marks := head.SchemaChanges[at].Mark(); marks {
			return []BaseFault{{Rule: StepLedgerRule, Entity: changeEntity(head, step.Change), Message: fmt.Sprintf(
				"the base runs %s, whose schema check refuses the indexes of the step of %s, so its pods cannot restart after it; deploy a release with the runtime library %s or later, with no new schema step, first", version, step.Change, first)}}
		}
	}
	return nil
}

// relaxFaults refuses each new relax of a field of the base that does not relax it in place
// (types.SchemaChange.RelaxedFrom): a shorter max_length, an enum value taken away, a field made required, or a
// retype that PostgreSQL cannot make with no rewrite. The baselines then differ too, as shapeAt does not undo it.
func relaxFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	for _, change := range head.SchemaChanges {
		if change.Kind != "relax" || slices.ContainsFunc(base.SchemaChanges, func(c types.SchemaChange) bool { return c.ID == change.ID }) {
			continue
		}
		// The relax is checked against its field as its own step leaves it, each later step undone (decision on
		// ST-DECL-Q17 (a), orchestrator under the owner's delegation, 2026-11-14).
		after, found, reason := declaration.FieldAtStep(head, change)
		if !found && reason == "" {
			continue
		}
		if reason == "" {
			var before types.Field
			before, reason = change.RelaxedFrom(after)
			// A relax that takes a public field of a listed entity out of the search, as a longer max_length past 500
			// characters does, names the item searchable, so its contract step drops the search index (ST-GEN-INV40). The
			// step of a relax without it keeps the index, and long values fail its write.
			if reason == "" && !change.RelaxesSearch() && after.Public() && !before.Unsearched() && after.Unsearched() && listed(head, change.Entity) {
				reason = fmt.Sprintf("it takes the field out of the search (a max_length over 500 after it, or searchable: false), and the field has a search index before it; add the item searchable to its definition, so its contract step drops the index: %s, searchable", change.Definition)
			}
		}
		if reason != "" {
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: change.Entity, Field: change.Field, Message: fmt.Sprintf("the relax %s of %s.%s does not relax the field in place: %s", change.ID, change.Entity, change.Field, reason)})
		}
	}
	return faults
}

// followsFaults refuses follows: true on a reference that the base has without it, unless a follows step adds it, and the
// end of follows, unless the base has the expand step of an unfollows of the reference and the head its contract step
// (ST-DECL-INV130): the table that the rows follow has the mark of its removed rows, and the release that runs now can
// have removed rows with rows below them. A reference that the head adds with its
// field or its entity has its mark from the add step.
func followsFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	before := slices.Concat(base.Entities, base.DroppedEntities)
	for _, now := range slices.Concat(head.Entities, head.DroppedEntities) {
		at := slices.IndexFunc(before, func(e types.Entity) bool { return e.Name == now.Name })
		if at < 0 {
			continue
		}
		was := before[at]
		for _, f := range now.Fields {
			had, has := was.References[f.Name].Follows, now.References[f.Name].Follows
			if had == has || !slices.ContainsFunc(was.Fields, func(w types.Field) bool { return w.Name == f.Name }) {
				continue
			}
			fault := BaseFault{Rule: BaseCompatRule, Entity: now.Name, Field: f.Name}
			if had {
				open := slices.IndexFunc(base.SchemaChanges, func(c types.SchemaChange) bool {
					return c.Kind == types.UnfollowsKind && c.Entity == now.Name && c.Field == f.Name && phaseOf(base, c.ID) == "expand"
				})
				if open < 0 {
					fault.Message = fmt.Sprintf("the head takes follows from the reference %s of %s, and a deleted row of %s can still have rows of %s below it, which the new release would show again; keep follows: true in this release and declare an unfollows step, and take follows away in the release after it", f.Name, now.Name, f.To, now.Name)
					fault.Declare = []SuggestedChange{{ID: kebab(now.Name) + "-" + kebab(f.Name) + "-unfollows", Kind: types.UnfollowsKind, Entity: now.Name, Field: f.Name, Phase: "expand"}}
				} else if id := base.SchemaChanges[open].ID; phaseOf(head, id) != "contract" {
					fault.Message = fmt.Sprintf("the head takes follows from the reference %s of %s, and the schema change %s has no contract step; put the contract step at the end of the schema history", f.Name, now.Name, id)
					fault.Declare = []SuggestedChange{suggestion(base, id, "contract")}
				} else {
					continue
				}
			} else if slices.ContainsFunc(head.SchemaChanges, func(c types.SchemaChange) bool {
				return c.Kind == "follows" && c.Entity == now.Name && c.Field == f.Name && !slices.ContainsFunc(base.SchemaChanges, func(b types.SchemaChange) bool { return b.ID == c.ID })
			}) {
				continue
			} else {
				fault.Message = fmt.Sprintf("the head lets the rows of %s follow %s by %s, which no schema step declares; the tables of the release that runs now have rows, so declare a follows step, which adds the mark of the removed rows to the table of %s", now.Name, f.To, f.Name, f.To)
				fault.Declare = []SuggestedChange{{ID: kebab(now.Name) + "-" + kebab(f.Name) + "-follows", Kind: "follows", Entity: now.Name, Field: f.Name, Phase: "expand"}}
			}
			faults = append(faults, fault)
		}
	}
	return faults
}

// withinFaults refuses a head that holds a reference of an entity of the base within another field than the base
// does, with no new schema change of kind within on the reference (ST-SUP-RC01-OC46, ST-DECL-Q42): the tables of the
// base have rows, so a composite key that the head adds is a within step, which builds the unique key, adds the key
// NOT VALID and validates it over the rows. A key that the head drops or moves has no step yet, so it is refused
// with no suggestion. A reference that the head adds with its field is a new column, which an add step adds. The step
// that makes an entity a tree adds the key of its parent too, so treeFault reports a new tree alone.
func withinFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	for _, now := range head.Entities {
		at := slices.IndexFunc(base.Entities, func(e types.Entity) bool { return e.Name == now.Name })
		if at < 0 {
			continue
		}
		was := base.Entities[at]
		for _, name := range slices.Sorted(maps.Keys(now.References)) {
			before, after := was.References[name].WithinField(), now.References[name].WithinField()
			newTree := now.Tree != nil && was.Tree == nil && now.Tree.Parent == name
			if before == after || newTree || !slices.ContainsFunc(was.Fields, func(f types.Field) bool { return f.Name == name }) {
				continue
			}
			stepped := slices.ContainsFunc(head.SchemaChanges, func(c types.SchemaChange) bool {
				return c.Kind == "within" && c.Entity == now.Name && c.Field == name && !slices.ContainsFunc(base.SchemaChanges, func(b types.SchemaChange) bool { return b.ID == c.ID })
			})
			switch {
			case before == "" && stepped:
			case before == "":
				faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: now.Name, Field: name, Message: fmt.Sprintf("the head holds the reference %s.%s within %s, which no schema step declares; the tables of the release that runs now have rows, so declare a within step, which adds the key and checks the rows", now.Name, name, after),
					Declare: []SuggestedChange{{ID: kebab(now.Name) + "-" + kebab(name) + "-within", Kind: "within", Entity: now.Name, Field: name, Phase: "expand"}}})
			default:
				faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: now.Name, Field: name, Message: fmt.Sprintf("the head changes the within of the reference %s.%s from %s, and no schema step drops a composite key yet; keep within: %s", now.Name, name, before, before)})
			}
		}
	}
	return faults
}

// fieldOf gives a stored field back as a declared field, for types.SchemaChange.RelaxedFrom. A string field whose
// search state is not the one of its max_length gives it as its searchable setting.
func fieldOf(field storedField) types.Field {
	s := field.Shape
	f := types.Field{Name: field.Name, Type: s.Type, MinLength: s.MinLength, MaxLength: s.MaxLength, Min: s.Min, Max: s.Max,
		Unique: s.Unique, UniqueComposite: s.UniqueComposite, Optional: s.Optional,
		Default: s.Default, Values: s.Values, To: s.To}
	if f.Type == types.FieldTypeString && s.Unsearched != f.LongText() {
		searchable := !s.Unsearched
		f.Searchable = &searchable
	}
	return f
}

// relaxDefinition gives the Definition of the relax that takes a field from the shape before to the shape after,
// and false when no relax does: the change is not only a longer max_length, more enum values, a default where there
// was none, an optional field, or an enum made a string with no max_length and no min_length.
func relaxDefinition(before, after fieldShape) (string, bool) {
	var items []string
	rest, restAfter := before, after
	switch {
	case before.Type == types.FieldTypeEnum && after.Type == types.FieldTypeString:
		if after.MaxLength != nil || after.MinLength != nil {
			return "", false
		}
		items = append(items, "type enum", "values "+strings.Join(before.Values, " "))
		rest.Type, rest.Values = after.Type, nil
	case before.Type != after.Type:
		return "", false
	}
	if !reflect.DeepEqual(before.MaxLength, after.MaxLength) && rest.Type == before.Type {
		if before.MaxLength == nil || after.MaxLength == nil || *after.MaxLength <= *before.MaxLength {
			return "", false
		}
		items = append(items, fmt.Sprintf("max_length %d", *before.MaxLength))
		rest.MaxLength = after.MaxLength
	}
	if !slices.Equal(before.Values, after.Values) && rest.Type == before.Type {
		for _, v := range before.Values {
			if !slices.Contains(after.Values, v) {
				return "", false
			}
		}
		items = append(items, "values "+strings.Join(before.Values, " "))
		rest.Values = after.Values
	}
	if before.Optional != after.Optional {
		if !after.Optional {
			return "", false
		}
		items = append(items, "required")
		rest.Optional = true
	}
	if !reflect.DeepEqual(before.Default, after.Default) {
		if before.Default != nil {
			return "", false
		}
		items = append(items, "no default")
		rest.Default = after.Default
	}
	// A field out of the search after the change, which had a search index before, needs the item searchable, whose
	// step drops the index (ST-GEN-INV40). No schema change builds a search index.
	if before.Unsearched != after.Unsearched {
		if before.Unsearched {
			return "", false
		}
		items = append(items, "searchable")
		rest.Unsearched = true
	}
	if len(items) == 0 || !reflect.DeepEqual(rest, restAfter) {
		return "", false
	}
	return strings.Join(items, ", "), true
}

// MigrationBodyRule is the rule of a fault of a changed body of a released migration (ST-GEN-INV38).
const MigrationBodyRule = "ST-GEN-INV38"

// migrationFile is the path of a generated SQL file of a migration, in the output namespace of its component: the
// group is the name of the file without .sql.
var migrationFile = regexp.MustCompile(`^(?:[^/]+/)*migrations/([^/]+)\.sql$`)

// tenancyRowSecurity is the name of the file of the row-level security of the tenancy component, whose migration the
// ledger names 100_tenancy_row_security (ST-SUP-RC27-OC03).
const tenancyRowSecurity = "row_security"

// ledgeredMigration gives the ledger name of the migration whose generated SQL file is at path, and whether the file
// is that of a ledgered migration: 001_initial or a schema step of the PostgreSQL adapter, or the row-level security
// of the tenancy component. Each such file holds exactly the body whose digest the ledger records.
func ledgeredMigration(path string) (string, bool) {
	match := migrationFile.FindStringSubmatch(path)
	if match == nil {
		return "", false
	}
	name := match[1]
	if name == tenancyRowSecurity {
		name = "100_tenancy_row_security"
	}
	return name, postgresadapter.CheckLedgerName(name) == nil
}

// MigrationBodyFaults refuses a head whose generated SQL file of a ledgered migration that the record at the base
// lists has another content digest than that record lists (ST-GEN-INV38): a database of that release applied the
// body, and the ledger check of its migration job refuses another one (ST-SUP-RC01-OC51). head gives the SHA-256 of
// each generated file of the head by its path in the output folder: the plan of stego plan and stego apply, or the
// record of the head for stego compat. A migration whose file the record at the base does not list is new, and a
// base with no record, or no head, gives no fault. Each fault names the migration, the file and the remedy.
//
// The one other body that the check accepts is a body whose digest at the base the head registers as an earlier
// digest of the same migration (ST-SUP-RC01-OC51): the body that an earlier version of the adapter wrote with the
// text of the seal checkpoints in it, which the ledger check of the head accepts too (walkthrough 19, W19-U1).
// migrate gives the content of each generated migrate.go of the adapter at the head by its path in the output
// folder, beside the migrations folder of the migration; with no such file, the check accepts no earlier digest.
func MigrationBodyFaults(base BaseSource, head map[string]string, migrate map[string][]byte) ([]BaseFault, error) {
	if base.Record == nil || head == nil {
		return nil, nil
	}
	state, err := decodeState(base.Record, ".stego/state.yaml at "+base.Ref)
	if err != nil {
		return nil, err
	}
	if state.LastApplied == nil {
		return nil, nil
	}
	var faults []BaseFault
	earlier := map[string]map[string][]string{}
	for _, path := range slices.Sorted(maps.Keys(state.LastApplied.Files)) {
		name, ledgered := ledgeredMigration(path)
		if !ledgered {
			continue
		}
		want := state.LastApplied.Files[path]
		got, generated := head[path]
		if !generated || got == want {
			continue
		}
		accepted, err := earlierBody(migrate, earlier, path, name, want)
		if err != nil {
			return nil, err
		}
		if accepted {
			continue
		}
		faults = append(faults, BaseFault{Rule: MigrationBodyRule, Message: fmt.Sprintf(
			"the migration %s has another body at the head: its generated file %s has the digest %s, and the record at the base ref %s (commit %s) lists %s. "+
				"A database of that release applied the body, and the body of an applied migration never changes: keep the body, and bring the change in a new schema step",
			name, path, got, base.Ref, base.Commit, want)})
	}
	return faults, nil
}

// earlierBody tells whether the head registers digest as an earlier digest of the migration name, whose generated SQL
// file is at file: the migrate.go of the adapter beside the migrations folder of the file calls
// RegisterEarlierDigests with the name and the digest (postgresadapter.EarlierDigests). read keeps the earlier
// digests of each migrate.go that it read, by its path.
func earlierBody(migrate map[string][]byte, read map[string]map[string][]string, file, name, digest string) (bool, error) {
	source := pathpkg.Join(pathpkg.Dir(pathpkg.Dir(file)), postgresadapter.MigrateFile)
	digests, done := read[source]
	if !done {
		content, there := migrate[source]
		if !there {
			return false, nil
		}
		var err error
		if digests, err = postgresadapter.EarlierDigests(content); err != nil {
			return false, fmt.Errorf("the generated file %s at the head: %w", source, err)
		}
		read[source] = digests
	}
	return slices.Contains(digests[name], digest), nil
}

// placeDifference tells which columns of a table are out of place in the CREATE TABLE of the head, when the base and the
// head have the same columns in another order: each such column with the column that it comes after in the head and in
// the base, and, for a drop of the head whose Definition gives the field another place, the place to give (walkthrough
// 20, W20-P-B). The columns out of place are those that a longest common order of the two leaves out; a column of a
// drop that alone leaves the two orders equal is the one out of place. It gives "" when the columns of the two differ.
func placeDifference(before postgresadapter.BaselineTable, baseKeys, headKeys []string, changes []types.SchemaChange) string {
	columns := func(keys []string) []string {
		var out []string
		for _, key := range keys {
			if name, ok := strings.CutPrefix(key, "column "); ok {
				out = append(out, name)
			}
		}
		return out
	}
	base, head := columns(baseKeys), columns(headKeys)
	if len(base) != len(head) || !slices.Equal(slices.Sorted(slices.Values(base)), slices.Sorted(slices.Values(head))) {
		return ""
	}
	var drops []types.SchemaChange
	for _, change := range changes {
		if change.Entity == before.Entity && change.Kind == "drop" && change.Field != "" {
			drops = append(drops, change)
		}
	}
	without := func(list []string, name string) []string {
		return slices.DeleteFunc(slices.Clone(list), func(n string) bool { return n == name })
	}
	var moved []string
	for _, drop := range drops {
		if slices.Contains(base, drop.Field) && slices.Equal(without(base, drop.Field), without(head, drop.Field)) {
			moved = []string{drop.Field}
			break
		}
	}
	if moved == nil {
		kept := commonOrder(base, head)
		for _, name := range head {
			if !kept[name] {
				moved = append(moved, name)
			}
		}
	}
	if len(moved) == 0 {
		return ""
	}
	previous := func(list []string, name string) string {
		at := slices.Index(list, name)
		if at <= 0 {
			return "first"
		}
		return "after " + list[at-1]
	}
	var text strings.Builder
	for _, name := range moved {
		fmt.Fprintf(&text, "the column %s is out of place: it comes %s in the head, and %s in the base.\n", name, previous(head, name), previous(base, name))
	}
	for _, drop := range drops {
		if !slices.Contains(moved, drop.Field) {
			continue
		}
		want := previous(base, drop.Field)
		dropped, reason := gen.DropDefinition(drop.Definition)
		given := "after " + dropped.After
		if dropped.First {
			given = "first"
		}
		if reason != "" || given == want {
			continue
		}
		fmt.Fprintf(&text, "Cause: the definition %q of the drop %s gives the field %s the place %q. Give it the place of the column in the base: end the definition with %q.\n",
			drop.Definition, drop.ID, drop.Field, given, want)
	}
	return text.String()
}

// commonOrder gives the names of a longest order that base and head share, so that each name it leaves out is one
// that the head puts in another place. A tie keeps the names of the base that come first.
func commonOrder(base, head []string) map[string]bool {
	n, m := len(base), len(head)
	length := make([][]int, n+1)
	for i := range length {
		length[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if base[i] == head[j] {
				length[i][j] = length[i+1][j+1] + 1
			} else {
				length[i][j] = max(length[i+1][j], length[i][j+1])
			}
		}
	}
	kept := map[string]bool{}
	for i, j := 0, 0; i < n && j < m; {
		switch {
		case base[i] == head[j]:
			kept[base[i]] = true
			i, j = i+1, j+1
		case length[i+1][j] >= length[i][j+1]:
			i++
		default:
			j++
		}
	}
	return kept
}

// createDifference tells how the CREATE TABLE of a table in the baseline of the head differs from the one of the base:
// each column or constraint that differs, is missing or is new, with its line in the base and in the head, and the
// schema change of the head that gives the field of the base, which a retype or a drop takes from its
// definition (walkthrough 14, W14-B3). When the two tables have the same columns in another order, it names each
// column out of place, its place in the base and the place that a drop gives it (placeDifference); else it gives the two
// texts.
func createDifference(before, after postgresadapter.BaselineTable, changes []types.SchemaChange) string {
	type item struct{ key, line string }
	items := func(create string) []item {
		var out []item
		for _, line := range strings.Split(create, "\n") {
			line = strings.TrimSuffix(strings.TrimSpace(line), ",")
			key := ""
			switch {
			case strings.HasPrefix(line, `"`):
				name, _, _ := strings.Cut(line[1:], `"`)
				key = "column " + name
			case strings.HasPrefix(line, `CONSTRAINT "`):
				name, _, _ := strings.Cut(strings.TrimPrefix(line, `CONSTRAINT "`), `"`)
				key = "constraint " + name
			default:
				continue
			}
			out = append(out, item{key, line})
		}
		return out
	}
	baseItems, headItems := items(before.Create), items(after.Create)
	headLine, baseLine := map[string]string{}, map[string]string{}
	for _, it := range headItems {
		headLine[it.key] = it.line
	}
	for _, it := range baseItems {
		baseLine[it.key] = it.line
	}
	var shared []string
	for _, it := range baseItems {
		if _, ok := headLine[it.key]; ok {
			shared = append(shared, it.key)
		}
	}
	var headOrder []string
	for _, it := range headItems {
		if _, ok := baseLine[it.key]; ok {
			headOrder = append(headOrder, it.key)
		}
	}
	whole := "the base creates\n" + before.Create + "and the head creates\n" + after.Create
	if !slices.Equal(shared, headOrder) {
		keys := func(list []item) []string {
			out := make([]string, len(list))
			for i, it := range list {
				out[i] = it.key
			}
			return out
		}
		if text := placeDifference(before, keys(baseItems), keys(headItems), changes); text != "" {
			return text
		}
		return whole
	}
	var text strings.Builder
	fields := map[string]bool{}
	for _, it := range baseItems {
		switch got, ok := headLine[it.key]; {
		case !ok:
			fmt.Fprintf(&text, "the %s\n  %s\nof the base is not in the head.\n", it.key, it.line)
		case got != it.line:
			fmt.Fprintf(&text, "the %s is\n  %s\nin the base and\n  %s\nin the head.\n", it.key, it.line, got)
		default:
			continue
		}
		fields[it.key] = true
	}
	for _, it := range headItems {
		if _, ok := baseLine[it.key]; !ok {
			fmt.Fprintf(&text, "the %s\n  %s\nof the head is not in the base.\n", it.key, it.line)
			fields[it.key] = true
		}
	}
	if text.Len() == 0 {
		return whole
	}
	table := strings.TrimPrefix(before.Table, "public.")
	for _, change := range changes {
		if change.Entity != before.Entity || (change.Kind != "retype" && change.Kind != "drop") {
			continue
		}
		named := false
		for key := range fields {
			for _, suffix := range []string{"check", "fkey", "key", "not_null", "complete"} {
				named = named || key == "constraint "+table+"_"+change.Field+"_"+suffix
			}
			named = named || key == "column "+change.Field
		}
		if !named {
			continue
		}
		if change.Definition == "" {
			fmt.Fprintf(&text, "Cause: the %s %s gives no definition, so the head takes the field %s before the change with its type alone. Give in definition the field as the base declares it, with each of its settings, such as its default and its limits.\n", change.Kind, change.ID, change.Field)
			continue
		}
		fmt.Fprintf(&text, "Cause: the head takes the field %s before the change from the definition %q of the %s %s. Give in it each setting of the field as the base declares it, such as its default and its limits.\n", change.Field, change.Definition, change.Kind, change.ID)
	}
	return text.String()
}

// RelateFaults gives the faults of ST-GEN-INV33 for the relations of the authorization schema (decision ST-SUP-Q212
// (a)): for each entity of the base with rows, each relation that the head writes for each row and the base does not
// write. The runtime writes the tuple of a relation only for the rows that a release that writes it makes, so the rows
// that the base made, and the rows that it makes during the rollout, get no tuple, and a permission through the
// relation denies them. The base writes a relation as the head does: the relation tenant when its schema gives the
// resource type of the entity the relation tenant of the subject type tenant, the relation of a relationship whose
// subject is a field or the caller, and the relation of a reference to an entity with a resource type. A relation
// whose subject is a field that the base entity does not store has no value on the rows that are there, so it needs
// no relate step. A base that binds no schema writes no relation, so a head that adds the schema gets a fault for each
// relation that it writes for the rows of the base (security review of PR #495, I1).
//
// The fault of a relation of an entity that a tenant owns suggests the relate step at expand, and a relate step of the
// entity and the relation corrects it. No relate step can correct two other faults, so they suggest no schema change
// and tell the author to give the permission another path (security review of PR #495, L1 and L2): a relation whose
// subject is the caller of the create, which no row holds, and a relation of an entity that is shared or system, whose
// rows the relate job does not read. The relation tenant of a shared or system entity is not checked: such a row has
// no tenant.
//
// It gives no fault when the check refused the base record, no release ran, or the head binds no schema. headSchema
// is the schema that the head binds, or nil.
func RelateFaults(check BaseCheck, base BaseSource, head *types.ServiceDeclaration, headSchema *declaration.AuthzSchema) ([]BaseFault, error) {
	if !check.Released || headSchema == nil || base.Declaration == nil || slices.ContainsFunc(check.Faults, func(f BaseFault) bool { return f.Rule == BaseRecordRule }) {
		return nil, nil
	}
	declared, err := base.Read()
	if err != nil {
		return nil, err
	}
	var baseSchema *declaration.AuthzSchema
	if declared.Authorization != nil && declared.Authorization.SchemaPath != "" {
		schemaPath := declared.Authorization.SchemaPath
		if base.Schema == nil {
			return nil, fmt.Errorf("the base ref %s (commit %s) binds the authorization schema %s, which the commit does not hold in the service folder", base.Ref, base.Commit, schemaPath)
		}
		if len(base.Schema) > declaration.MaxSchemaBytes {
			return nil, fmt.Errorf("the authorization schema %s at the base ref %s (commit %s) is larger than %d bytes", schemaPath, base.Ref, base.Commit, declaration.MaxSchemaBytes)
		}
		if baseSchema, err = declaration.CompileAuthzSchema(schemaPath, base.Schema); err != nil {
			return nil, fmt.Errorf("the authorization schema %s at the base ref %s (commit %s): %w", schemaPath, base.Ref, base.Commit, err)
		}
	}
	var faults []BaseFault
	for _, entity := range head.Entities {
		before, ok := findStoredEntity(declared, entity.Name)
		if !ok || entity.ResourceType == "" {
			continue
		}
		owned := entity.Tenant == "" || entity.Tenant == "owned"
		written := writtenRelations(head, entity, headSchema)
		if !owned {
			delete(written, declaration.TenantRelation)
		}
		callers := callerRelations(entity)
		// The relations that the base writes for its rows, each with its source: none when it binds no schema or gives
		// the entity another resource type. The caller relations of the base are a set of their own, which only the
		// check of the caller relations of the head reads (security review of PR #497, L1).
		was := map[string]writtenRelation{}
		var wasCallers []string
		if baseSchema != nil && before.ResourceType == entity.ResourceType {
			was = writtenRelations(declared, before, baseSchema)
			wasCallers = callerRelations(before)
		}
		for _, relation := range slices.Sorted(maps.Keys(written)) {
			source := written[relation]
			// The base writes the relation already when it writes it from the same source: tenant, the same field or
			// the same reference, each by its ID, so a field with a new name is found (security review of PR #497, L2).
			if prior, ok := was[relation]; slices.Contains(callers, relation) || ok && prior.kind == source.kind && prior.field == source.field {
				continue
			}
			if source.field != "" && !slices.ContainsFunc(before.Fields, func(f types.Field) bool { return f.Name == source.field }) {
				continue
			}
			if !owned {
				faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Field: source.field,
					Message: fmt.Sprintf("the head writes the relation %s#%s for each row of %s, and the base does not write it: the rows that the base made get no tuple of it, and a permission through %s denies them. %s is %s, and a relate step reads only the rows that a tenant owns, so no schema change gives them the tuple. Give the permission another path, through a relation that the base writes for the rows of %s", entity.ResourceType, relation, entity.Name, relation, entity.Name, entity.Tenant, entity.Name)})
				continue
			}
			if slices.ContainsFunc(head.SchemaChanges, func(c types.SchemaChange) bool {
				return c.Kind == "relate" && c.Entity == entity.Name && c.Relation == relation
			}) {
				continue
			}
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name, Field: source.field,
				Message: fmt.Sprintf("the head writes the relation %s#%s for each row of %s, and the base does not write it: the runtime writes its tuple only for the rows that the head makes, so the rows that the base made, and the rows that it makes during the rollout, get none, and a permission through %s denies them. Declare a schema change of kind relate for %s and the relation %s, with its expand step at the end of the schema history; its relate job gives each row the tuple", entity.ResourceType, relation, entity.Name, relation, entity.Name, relation),
				Declare: []SuggestedChange{{ID: kebab(entity.Name) + "-" + kebab(relation) + "-relate", Kind: "relate", Entity: entity.Name, Needs: "relation: " + relation, Phase: "expand"}}})
		}
		for _, relation := range callers {
			if slices.Contains(wasCallers, relation) {
				continue
			}
			faults = append(faults, BaseFault{Rule: BaseCompatRule, Entity: entity.Name,
				Message: fmt.Sprintf("the head writes the relation %s#%s from the caller of each create of %s, and the base does not write it: the rows that the base made, and the rows that it makes during the rollout, get no tuple of it, and a permission through %s denies them. No row holds the caller of its create, so no relate step gives them the tuple. Give the permission another path, through a relation that the rows of %s get: the relation of a relationship whose subject is a field that the rows hold, of a reference, or tenant, each with its relate step", entity.ResourceType, relation, entity.Name, relation, entity.Name)})
		}
	}
	return faults, nil
}

// callerRelations gives, in their declared order, the relation of each relationship of the entity whose subject is the
// caller of the create, which the runtime writes for each row that a create makes and which no row holds.
func callerRelations(entity types.Entity) []string {
	var relations []string
	for _, r := range entity.Relationships {
		if r.SubjectSource == types.SubjectSourceCaller && r.Relation != "" && !slices.Contains(relations, r.Relation) {
			relations = append(relations, r.Relation)
		}
	}
	return relations
}

// writtenRelation is the source of a relation that the runtime writes for each row: its kind (field, reference or
// tenant) and the field that holds its subject, or empty for tenant.
type writtenRelation struct{ kind, field string }

// writtenRelations gives each relation that the runtime writes for each row of the entity, as the command generator
// writes the tuples of a row, with its source: the relation of a relationship whose subject is a field, the relation
// of a reference to an entity with a resource type, and the relation tenant when the schema gives the resource type of
// the entity the relation tenant of the subject type tenant.
func writtenRelations(service *types.ServiceDeclaration, entity types.Entity, schema *declaration.AuthzSchema) map[string]writtenRelation {
	written := map[string]writtenRelation{}
	for _, r := range entity.Relationships {
		if r.SubjectSource == types.SubjectSourceField && r.Relation != "" {
			written[r.Relation] = writtenRelation{kind: "field", field: r.SubjectField}
		}
	}
	for _, f := range entity.Fields {
		ref, ok := entity.References[f.Name]
		if f.Type != types.FieldTypeRef || !ok || ref.Relation == "" {
			continue
		}
		if to, ok := findStoredEntity(service, f.To); ok && to.ResourceType != "" {
			if _, taken := written[ref.Relation]; !taken {
				written[ref.Relation] = writtenRelation{kind: "reference", field: f.Name}
			}
		}
	}
	if _, taken := written["tenant"]; !taken && schema.RelationAdmits(entity.ResourceType, "tenant", "tenant") {
		written["tenant"] = writtenRelation{kind: "tenant"}
	}
	return written
}
