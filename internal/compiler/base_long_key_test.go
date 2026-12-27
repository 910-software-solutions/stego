package compiler

import (
	"strings"
	"testing"
)

func TestBaseLongKey(t *testing.T) {
	t.Run("ST-GEN-INV42-T A base that runs a long text field in a key gets a fault that names the field and what to declare", func(t *testing.T) {
		td01 := string(userManagementBase(t))
		const name = "{ name: name, type: string, unique: true, min_length: 1, max_length: 255 }"
		if !strings.Contains(td01, name) {
			t.Fatal("TD01 has no Organization.name of max_length 255")
		}
		long := strings.Replace(td01, name, "{ name: name, type: string, unique: true, min_length: 1, max_length: 1000 }", 1)
		keyFaults := func(base, head string) []BaseFault {
			var found []BaseFault
			for _, fault := range longTextFaults(t, base, head, "6.34.0") {
				if fault.Rule == LongKeyRule {
					found = append(found, fault)
				}
			}
			return found
		}
		const message = "the base runs Organization.name as unique with a max_length of 1000, so the write of a value of more than about 2700 bytes in UTF-8 fails at its index; stego validate now refuses such a field. Add a new field with a max_length of at most 500 in its place, and drop this field with a schema change of kind drop; copy the values that you need to the new field before the contract step of the drop, which deletes the old ones for good"
		faults := keyFaults(long, long)
		if len(faults) != 1 || faults[0].Entity != "Organization" || faults[0].Field != "name" || faults[0].Message != message {
			t.Errorf("a base and a head with the unique Organization.name of max_length 1000: got %+v, want one %s fault at Organization.name with the message %q", faults, LongKeyRule, message)
		}
		// The controls: the base of TD01, whose unique fields have a max_length of 255.
		if faults := keyFaults(td01, td01); len(faults) != 0 {
			t.Errorf("TD01 as base and head: got %+v, want no %s fault", faults, LongKeyRule)
		}
		// A head that keeps the field with a max_length of 500 has no such key: other faults of the check name its
		// shorter max_length.
		shorter := strings.Replace(long, "max_length: 1000 }", "max_length: 500 }", 1)
		if faults := keyFaults(long, shorter); len(faults) != 0 {
			t.Errorf("a head with Organization.name of max_length 500: got %+v, want no %s fault", faults, LongKeyRule)
		}
		// A head that no longer has the field.
		renamed := strings.Replace(long, "{ name: name, type: string, unique: true, min_length: 1, max_length: 1000 }", "{ name: title, type: string, unique: true, min_length: 1, max_length: 500 }", 1)
		if faults := keyFaults(long, renamed); len(faults) != 0 {
			t.Errorf("a head with no Organization.name: got %+v, want no %s fault", faults, LongKeyRule)
		}
		// A head that no longer has the entity: the entity of the head in its place, Company, keeps the long key, but
		// it is not the entity of the base (security review sec-39-43, mutant M11).
		if faults := keyFaults(long, strings.ReplaceAll(long, "Organization", "Company")); len(faults) != 0 {
			t.Errorf("a head with no entity Organization: got %+v, want no %s fault", faults, LongKeyRule)
		}
		// The fault names the max_length of the base, which the release runs, not that of the head (security review
		// sec-39-43, mutant M12).
		longer := strings.Replace(long, "max_length: 1000 }", "max_length: 2000 }", 1)
		if faults := keyFaults(long, longer); len(faults) != 1 || faults[0].Message != message {
			t.Errorf("a base with Organization.name of max_length 1000 and a head of 2000: got %+v, want one %s fault with the message %q", faults, LongKeyRule, message)
		}
		// An upsert key is a key too (decision ST-DECL-Q51 (b)): OrgSetting.key of the upsert key of org-settings.
		const key = "{ name: key, type: string, max_length: 255 }"
		if !strings.Contains(td01, key) {
			t.Fatal("TD01 has no OrgSetting.key of max_length 255")
		}
		longUpsert := strings.Replace(td01, key, "{ name: key, type: string, max_length: 1000 }", 1)
		const upsertMessage = "the base runs OrgSetting.key as in the upsert key of the collection org-settings with a max_length of 1000, so the write of a value of more than about 2700 bytes in UTF-8 fails at its index; stego validate now refuses such a field. Add a new field with a max_length of at most 500 in its place, and drop this field with a schema change of kind drop; copy the values that you need to the new field before the contract step of the drop, which deletes the old ones for good"
		faults = keyFaults(longUpsert, longUpsert)
		if len(faults) != 1 || faults[0].Entity != "OrgSetting" || faults[0].Field != "key" || faults[0].Message != upsertMessage {
			t.Errorf("a base and a head with OrgSetting.key of max_length 1000 in an upsert key: got %+v, want one %s fault at OrgSetting.key with the message %q", faults, LongKeyRule, upsertMessage)
		}
		if faults := keyFaults(longUpsert, strings.Replace(td01, key, "{ name: key, type: string, max_length: 500 }", 1)); len(faults) != 0 {
			t.Errorf("a head with OrgSetting.key of max_length 500: got %+v, want no %s fault", faults, LongKeyRule)
		}
	})
}
