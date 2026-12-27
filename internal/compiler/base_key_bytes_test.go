package compiler

import (
	"strings"
	"testing"
)

func TestBaseKeyBytes(t *testing.T) {
	t.Run("ST-GEN-INV43-T A base that runs a key that can pass the bytes of an index entry gets a fault that names the key and what to declare", func(t *testing.T) {
		td01 := string(userManagementBase(t))
		const name = "{ name: name, type: string, unique: true, min_length: 1, max_length: 255 }"
		if !strings.Contains(td01, name) {
			t.Fatal("TD01 has no Organization.name of max_length 255")
		}
		// 450 characters of 4 bytes and the 255 bytes of the tenant column of the pooled TD01 are 2055 bytes. No field
		// alone passes 500 characters, so ST-GEN-INV42 gives no fault.
		sized := func(declaration, field string, length string) string {
			return strings.Replace(declaration, field, strings.Replace(field, "max_length: 255", "max_length: "+length, 1), 1)
		}
		long := sized(td01, name, "450")
		keyFaults := func(base, head string) []BaseFault {
			var found []BaseFault
			for _, fault := range longTextFaults(t, base, head, "6.34.0") {
				if fault.Rule == KeyBytesRule {
					found = append(found, fault)
				}
			}
			return found
		}
		const tail = ", more than the 2000 bytes of an index entry, so the write of long values fails at its unique index; stego validate now refuses such a key. Add new fields that fit in its place, and drop the fields that do not with a schema change of kind drop; copy the values that you need to the new fields before the contract step of the drop, which deletes the old ones for good"
		const message = `the base runs the unique field "name" of the entity Organization, which can hold 2055 bytes` + tail
		faults := keyFaults(long, long)
		if len(faults) != 1 || faults[0].Entity != "Organization" || faults[0].Field != "name" || faults[0].Message != message {
			t.Errorf("a base and a head with the unique Organization.name of max_length 450: got %+v, want one %s fault at Organization.name with the message %q", faults, KeyBytesRule, message)
		}
		// The controls: TD01 as it is, a head whose key fits (436 characters and the tenant column are 1999 bytes),
		// and a head with no entity Organization.
		if faults := keyFaults(td01, td01); len(faults) != 0 {
			t.Errorf("TD01 as base and head: got %+v, want no %s fault", faults, KeyBytesRule)
		}
		if faults := keyFaults(long, sized(td01, name, "436")); len(faults) != 0 {
			t.Errorf("a head with Organization.name of max_length 436: got %+v, want no %s fault", faults, KeyBytesRule)
		}
		if faults := keyFaults(long, strings.ReplaceAll(long, "Organization", "Company")); len(faults) != 0 {
			t.Errorf("a head with no entity Organization: got %+v, want no %s fault", faults, KeyBytesRule)
		}
		// The fault names the sum of the base, which the release runs, not that of the head.
		if faults := keyFaults(long, sized(td01, name, "480")); len(faults) != 1 || faults[0].Message != message {
			t.Errorf("a base with Organization.name of max_length 450 and a head of 480: got %+v, want one %s fault with the message %q", faults, KeyBytesRule, message)
		}
		// An upsert key: the lookup of org-settings is org_id and OrgSetting.key, 16 bytes, 1800 bytes and 255 bytes.
		const key = "{ name: key, type: string, max_length: 255 }"
		if !strings.Contains(td01, key) {
			t.Fatal("TD01 has no OrgSetting.key of max_length 255")
		}
		longUpsert := sized(td01, key, "450")
		const upsertMessage = "the base runs the upsert key of the collection org-settings [org_id, key] of the entity OrgSetting, which can hold 2071 bytes" + tail
		faults = keyFaults(longUpsert, longUpsert)
		if len(faults) != 1 || faults[0].Entity != "OrgSetting" || faults[0].Field != "org_id" || faults[0].Message != upsertMessage {
			t.Errorf("a base and a head with OrgSetting.key of max_length 450 in an upsert key: got %+v, want one %s fault at OrgSetting.org_id with the message %q", faults, KeyBytesRule, upsertMessage)
		}
		if faults := keyFaults(longUpsert, td01); len(faults) != 0 {
			t.Errorf("a head with OrgSetting.key of max_length 255: got %+v, want no %s fault", faults, KeyBytesRule)
		}
		// A bytes field in a key has no bound.
		bytes := strings.Replace(td01, key, "{ name: key, type: bytes }", 1)
		const bytesMessage = `the base runs the upsert key of the collection org-settings [org_id, key] of the entity OrgSetting, which holds the field "key" of type bytes, whose values have no bound, so the write of a long value fails at its unique index; stego validate now refuses such a key. Add new fields that fit in its place, and drop the fields that do not with a schema change of kind drop; copy the values that you need to the new fields before the contract step of the drop, which deletes the old ones for good`
		if faults := keyFaults(bytes, bytes); len(faults) != 1 || faults[0].Message != bytesMessage {
			t.Errorf("a base and a head with OrgSetting.key of type bytes in an upsert key: got %+v, want one %s fault with the message %q", faults, KeyBytesRule, bytesMessage)
		}
	})
}
