package authz

import (
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/internal/staging"
)

// TestGuest proves the subject of a guest, and that the runtime takes it from no declaration and no field.
func TestGuest(t *testing.T) {
	t.Run("ST-SUP-RP06-LC07-T06 A guest is the subject guest with the ID that the same person has as a member, and no declared person type or field gives it", func(t *testing.T) {
		identity := verifiedIdentity(t, "u-42")
		member, err := Person("user", identity)
		if err != nil {
			t.Fatal(err)
		}
		guest, err := Guest(identity)
		if err != nil {
			t.Fatal(err)
		}
		if got := guest.Subject(); got.Type != "guest" || got.ID != member.Subject().ID || !guest.IsGuest() || member.IsGuest() {
			t.Fatalf("the guest is %v and the member %v, want guest and user with one ID", got, member.Subject())
		}
		if _, err := Guest(authn.Identity{}); err == nil {
			t.Error("a guest with no identity passes")
		}
		if _, err := SubjectOf(GuestType, identity); err == nil {
			t.Error("the person type guest gives a subject")
		}
		if _, err := Person(GuestType, identity); err == nil {
			t.Error("the person type guest gives a principal")
		}
		if _, err := PersonSubject(GuestType, "https://issuer.authz.test/realms/r1", "u-42"); err == nil {
			t.Error("the person type guest gives a subject for a grant")
		}
		// A consumer decides a message that a guest staged as that guest.
		staged, err := StagingPrincipal(staging.NewStaging(), guest.Subject().String())
		if err != nil || !staged.IsGuest() || staged.Subject() != guest.Subject() {
			t.Errorf("the staging principal of a guest is %v with %v, want the guest", staged.Subject(), err)
		}
		tn := mustTenant(t, "t1")
		if err := CheckSubject(tn, guest.Subject()); err == nil {
			t.Error("a field that names a guest passes")
		}
		// A service can have a resource type with the name guest: its subjects are rows of the tenant.
		row, err := NewResource(tn, GuestType, "room-7")
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckSubject(tn, Subject{Type: row.Type, ID: row.ID}); err != nil {
			t.Errorf("a row of a resource type with the name guest is refused: %v", err)
		}
	})
}
