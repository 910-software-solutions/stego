package declaration

import (
	"fmt"
	"reflect"
	"slices"

	"github.com/910-software-solutions/stego/internal/types"
)

// validateIdentities gives the faults of the ids and of the names that reading found (ST-DECL-INV126): an id that has
// not the form of a name, an id or a name that stands for two entities, or for two fields of one entity, and a
// reference that names a renamed thing by its id.
func validateIdentities(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	for _, f := range service.IdentityFaults {
		faults = append(faults, ValidationError{Category: f.Kind, Rule: f.Rule, Path: f.Path, Found: f.Found, Allowed: f.Allowed, Message: f.Message})
	}
	return faults
}

// idByName gives the ID of the live entity, or of the live field of the entity with the ID entity, whose written name
// is name, when the name is no ID itself, and false otherwise. The entity is empty for the name of an entity.
func idByName(service *types.ServiceDeclaration, entity, name string) (string, bool) {
	if entity == "" {
		id := ""
		for _, e := range service.AllEntities() {
			if e.Name == name {
				return "", false
			}
			if e.Label == name && e.DroppedBy == "" {
				id = e.Name
			}
		}
		return id, id != "" && name != ""
	}
	e, _ := findEntity(service.Entities, entity)
	if _, isID := findField(e, name); isID || name == "" {
		return "", false
	}
	at := slices.IndexFunc(e.Fields, func(f types.Field) bool { return f.Label == name })
	if at < 0 {
		return "", false
	}
	return e.Fields[at].Name, true
}

// identityHint tells the ID to write in a schema change that names a renamed entity or field by its name
// (ST-DECL-INV126), or gives empty text: schema_changes and schema_history go by IDs, which never change.
func identityHint(service *types.ServiceDeclaration, change types.SchemaChange) string {
	if id, ok := idByName(service, "", change.Entity); ok {
		return fmt.Sprintf("; %s is a name, and a schema change names an entity by its id, so write entity: %s", change.Entity, id)
	}
	for _, at := range []struct{ key, name string }{{"field", change.Field}, {"from", change.From}} {
		if at.key == "from" && change.Kind != "rename" {
			continue
		}
		if id, ok := idByName(service, change.Entity, at.name); ok {
			return fmt.Sprintf("; %s is a name, and a schema change names a field by its id, so write %s: %s", at.name, at.key, id)
		}
	}
	return ""
}

// ValidateSettingIdentities refuses a setting of a component that names a renamed entity or field by its name
// (ST-DECL-INV126): a setting of the type entity-ref or field-ref takes the ID, as the component never learns the
// name. The entity of a field-ref is the entity-ref beside it, or any entity when there is none.
func ValidateSettingIdentities(service *types.ServiceDeclaration, path string, values map[string]any, schema map[string]types.ConfigField) []ValidationError {
	var entities []string
	for _, key := range sortedKeys(values) {
		if name, ok := values[key].(string); ok && schema[key].Type == "entity-ref" && key == "entity" {
			if id, renamed := idByName(service, "", name); renamed {
				name = id
			}
			entities = []string{name}
		}
	}
	if entities == nil {
		entities = entityNameList(service.Entities)
	}
	var faults []ValidationError
	var check func(path string, value any, field types.ConfigField)
	check = func(path string, value any, field types.ConfigField) {
		refuse := func(kind, name, id string) {
			faults = append(faults, ValidationError{Category: "config", Rule: "identity-reference", Path: path, Found: name, Allowed: []string{id},
				Message: fmt.Sprintf("%s: %s is the name of the %s with the id %s; a component setting takes the id, so write %s", path, name, kind, id, id)})
		}
		if name, ok := value.(string); ok {
			switch field.Type {
			case "entity-ref":
				if id, renamed := idByName(service, "", name); renamed {
					refuse("entity", name, id)
				}
			case "field-ref":
				for _, entity := range entities {
					if id, renamed := idByName(service, entity, name); renamed {
						refuse("field", name, id)
						break
					}
				}
			}
			return
		}
		list := reflect.ValueOf(value)
		if field.Type != "list" || field.Items == nil || !list.IsValid() || list.Kind() != reflect.Slice {
			return
		}
		for i := range list.Len() {
			item, at := list.Index(i).Interface(), fmt.Sprintf("%s[%d]", path, i)
			if field.Items.Inline != nil {
				check(at, item, *field.Items.Inline)
			} else if object, ok := item.(map[string]any); ok {
				faults = append(faults, ValidateSettingIdentities(service, at, object, field.Items.Fields)...)
			}
		}
	}
	for _, key := range sortedKeys(values) {
		check(path+"."+key, values[key], schema[key])
	}
	return faults
}

// NoteRenamed adds to each fault that names a renamed entity or field by its ID alone, in its message or in its
// allowed values, the name that the author wrote, and the ID to one that has the name alone (ST-DECL-INV125).
func NoteRenamed(service *types.ServiceDeclaration, faults []ValidationError) {
	if service == nil {
		return
	}
	for i := range faults {
		faults[i].Message = service.NoteRenamed(faults[i].Message, faults[i].Allowed...)
	}
}
