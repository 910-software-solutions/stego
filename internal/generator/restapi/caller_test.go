package restapi

import (
	"os"
	"strings"
	"testing"
)

func TestCallerIsTheAccount(t *testing.T) {
	t.Run("ST-SUP-RP33-LC03-T08 The generated code knows a caller by the account, and by no subject alone", func(t *testing.T) {
		// The emitters are Go text in these files, so a subject that any of them emits is there.
		for _, file := range []string{"runtime_data.go", "../grpcapplication/runtime_data.go"} {
			source, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			text := string(source)
			if !strings.Contains(text, ".Account()") {
				t.Errorf("%s emits no account", file)
			}
			// The one use left joins the subject to its issuer, for a caller with no account.
			text = strings.ReplaceAll(text, `id.Issuer() + \" \" + id.UserID()`, "")
			if strings.Contains(text, ".UserID()") {
				t.Errorf("%s emits the subject of the caller alone", file)
			}
		}
	})
}
