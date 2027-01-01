package command

// Renamable gives the fields of the entity, by their names, to which a restore from the trash may give a new value: those
// of its unique rules (ST-SUP-RP10-LC72). below tells whether the rows below a restored row can have taken values too, so
// that a restore also takes new values for them (ST-SUP-RP10-LC74).
func (r Relations) Renamable(entity string) (fields []string, below bool) {
	m := r.marks[entity]
	if m == nil || m.entity.Trash == nil {
		return nil, false
	}
	for _, f := range m.entity.Fields {
		if m.renamable(f) {
			fields = append(fields, f.Name)
		}
	}
	return fields, m.under && len(fields) > 0
}
