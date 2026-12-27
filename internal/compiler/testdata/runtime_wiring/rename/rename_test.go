package check

import (
	"net/http"
	"os"
	"testing"

	"github.com/google/uuid"
)

// TestRename runs two releases on one database: the first, and one that gives the service, an entity and its fields
// new names with their ids. The second is the next release of start, so its migration job has run on the database.
func TestRename(t *testing.T) {
	t.Run("ST-DECL-INV125-T A release with new names and their ids reads and writes the sealed values of the release before", renamedRelease)
}

func renamedRelease(t *testing.T) {
	s := start(t)
	if s.nextRelease.err != nil {
		t.Fatalf("the migration job of the release with the new names: %v\n%s", s.nextRelease.err, s.nextRelease.output)
	}
	owner := s.as("u-"+uuid.NewString()[:8], "t-"+uuid.NewString()[:8])
	s.provisioned(t, owner.tenant.ID())
	create := func(token, pin string) string {
		got := s.send(&owner, http.MethodPost, "/orders", "k-"+uuid.NewString(), `{"sku":"v-`+uuid.NewString()[:8]+`","qty":1,"api_token":"`+token+`","pin":"`+pin+`"}`)
		if got.status != http.StatusCreated {
			t.Fatalf("create: %d %s", got.status, got.body)
		}
		id := got.member(t, "id")
		s.own(owner, id)
		s.canEdit(t, owner, id)
		return id
	}
	check := func(step, id, token, pin string) {
		t.Helper()
		if tokenOK, pinOK, status := s.verified(t, owner, id, token, pin); !tokenOK || !pinOK {
			t.Errorf("%s: the token opens %t and the pin matches %t, with the status %d", step, tokenOK, pinOK, status)
		}
	}
	first := create("token-of-the-first-release", "1234567")
	check("the first release reads its own value", first, "token-of-the-first-release", "1234567")
	runBinary = os.Getenv("STEGO_WIRING_NEXT_BINARY")
	s.restart(t)
	check("the renamed release reads the value of the first", first, "token-of-the-first-release", "1234567")
	second := create("token-of-the-renamed-release", "7654321")
	check("the renamed release reads its own value", second, "token-of-the-renamed-release", "7654321")
	runBinary = os.Getenv("STEGO_WIRING_BINARY")
	s.restart(t)
	check("after a roll back the first release reads the value of the renamed one", second, "token-of-the-renamed-release", "7654321")
	check("after a roll back the first release reads its own value", first, "token-of-the-first-release", "1234567")
}
