package compiler

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
)

func TestGuestLock(t *testing.T) {
	t.Run("ST-SUP-RC27-OC39-T21 The lock of a shared row finds no row that is removed or that follows one that is removed or in the trash, and reads nothing more for a row that follows none", func(t *testing.T) {
		shares := map[string]types.Share{"viewer": {GivenBy: "edit"}}
		follows := types.EntityAuthorization{ResourceType: "task", Shares: shares, References: map[string]types.Reference{"project_id": {Relation: "project", Follows: true}}}
		service := &types.ServiceDeclaration{Tenancy: &types.Tenancy{Guests: &types.TenantGuests{Permission: "see_guests"}}, Entities: []types.Entity{
			{Name: "Project", Trash: &types.Trash{KeepFor: "30d"}, EntityAuthorization: types.EntityAuthorization{ResourceType: "project", Shares: shares}},
			{Name: "Task", Fields: []types.Field{{Name: "project_id", Type: types.FieldTypeRef, To: "Project"}}, EntityAuthorization: follows},
			{Name: "Memo", EntityAuthorization: types.EntityAuthorization{ResourceType: "memo", Shares: shares}}}}
		wired, err := wireGuests(service)
		if err != nil {
			t.Fatal(err)
		}
		for i, want := range [][]string{{`AND NOT (public."projects"."removed_at" IS NOT NULL)`}, {`a1."id" = public."tasks"."project_id" AND NOT (a1."removed_at" IS NOT NULL OR a1."trashed_at" IS NOT NULL)`}, {`$1 AND "id" = $2::uuid FOR KEY SHARE`}} {
			for _, text := range append(want, "FOR KEY SHARE") {
				if got := wired.Entities[i].LockRow; !strings.Contains(got, text) {
					t.Errorf("the lock of %s is %s, and it does not hold %s", wired.Entities[i].ID, got, text)
				}
			}
		}
	})
}
