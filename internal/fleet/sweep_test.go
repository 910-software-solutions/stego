package fleet

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeRecord writes a committed record into a new checkout and gives the checkout.
func writeRecord(t *testing.T, record string) string {
	t.Helper()
	checkout := t.TempDir()
	if err := os.MkdirAll(filepath.Join(checkout, ".stego"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, RecordPath), []byte(record), 0o644); err != nil {
		t.Fatal(err)
	}
	return checkout
}

func TestSweepReadsTheRuntimePin(t *testing.T) {
	t.Run("ST-DIS-UC02-R01-T03 The sweep reads records of format versions 2 and 3, and gives the runtime version that a format 3 record holds", func(t *testing.T) {
		digest := strings.Repeat("a", 64)
		body := "last_applied:\n    service_name: %s\n    components:\n        jwt-auth: {version: 2.4.0, sha: " + digest + "}\n"
		older := writeRecord(t, "format_version: 2\n"+strings.Replace(body, "%s", "alpha", 1))
		current := writeRecord(t, "format_version: 3\n"+strings.Replace(body, "%s", "bravo", 1)+
			"    archetype:\n        name: rest-crud\n        version: 3.1.0\n        runtime:\n            module: github.com/910-software-solutions/stego/registry/runtime\n            version: v0.1.0\n            sum: h1:LBQv5u8LCsWvwtBuRBSnvN3h7IWSNQHlDW4Og0dSH2g=\n")
		pinless := writeRecord(t, "format_version: 3\n"+strings.Replace(body, "%s", "charlie", 1))
		future := writeRecord(t, "format_version: 8\n"+strings.Replace(body, "%s", "delta", 1))

		sweep := Project([]string{older, current, pinless, future})
		if len(sweep.Services) != 2 || sweep.Services[0].Name != "alpha" || sweep.Services[1].Name != "bravo" {
			t.Fatalf("services = %+v, want alpha and bravo", sweep.Services)
		}
		if sweep.Services[0].Runtime != nil {
			t.Fatalf("the format 2 record gave the runtime %+v", sweep.Services[0].Runtime)
		}
		want := Runtime{Module: "github.com/910-software-solutions/stego/registry/runtime", Version: "v0.1.0", Sum: "h1:LBQv5u8LCsWvwtBuRBSnvN3h7IWSNQHlDW4Og0dSH2g="}
		if got := sweep.Services[1].Runtime; got == nil || *got != want {
			t.Fatalf("the format 3 record gave the runtime %+v, want %+v", got, want)
		}
		if len(sweep.Services[1].Pins) != 1 || sweep.Services[1].Pins[0].Digest != digest {
			t.Fatalf("pins = %+v", sweep.Services[1].Pins)
		}
		if len(sweep.Unknown) != 2 || sweep.Unknown[0].Path != pinless || !strings.Contains(sweep.Unknown[0].Reason, "runtime library pin") ||
			sweep.Unknown[1].Path != future || sweep.Unknown[1].FormatVersion != 8 {
			t.Fatalf("unknown = %+v, want the pinless record and format version 8", sweep.Unknown)
		}
	})
}

// sealed gives the record with its last line, the digest of every byte before it, as the compiler writes a record of
// format version 7.
func sealed(record string) string {
	sum := sha256.Sum256([]byte(record))
	return record + "record_sha256: " + hex.EncodeToString(sum[:]) + "\n"
}

func TestSweepChecksTheRecordDigest(t *testing.T) {
	t.Run("ST-DIS-UC02-R02-T02 A checkout whose record of format version 7 is broken is reported as unknown, and its pins are not read", func(t *testing.T) {
		digest := strings.Repeat("a", 64)
		body := "format_version: 7\nlast_applied:\n    service_name: %s\n    components:\n        jwt-auth: {version: 2.4.0, sha: " + digest + "}\n" +
			"    archetype:\n        name: rest-crud\n        version: 3.1.0\n        runtime:\n            module: github.com/910-software-solutions/stego/registry/runtime\n            version: v0.1.0\n            sum: h1:LBQv5u8LCsWvwtBuRBSnvN3h7IWSNQHlDW4Og0dSH2g=\n"
		whole := sealed(strings.Replace(body, "%s", "alpha", 1))
		cut := whole[:strings.LastIndex(whole, "record_sha256: ")]
		edited := strings.Replace(sealed(strings.Replace(body, "%s", "bravo", 1)), "version: 2.4.0", "version: 2.5.0", 1)
		crlf := strings.ReplaceAll(sealed(strings.Replace(body, "%s", "delta", 1)), "\n", "\r\n")
		checkouts := []string{writeRecord(t, whole), writeRecord(t, cut), writeRecord(t, edited), writeRecord(t, crlf)}
		sweep := Project(checkouts)
		if len(sweep.Services) != 1 || sweep.Services[0].Name != "alpha" || len(sweep.Services[0].Pins) != 1 {
			t.Fatalf("services = %+v, want alpha alone", sweep.Services)
		}
		if len(sweep.Unknown) != 3 {
			t.Fatalf("unknown = %+v, want the cut, the edited and the CRLF record", sweep.Unknown)
		}
		for i, want := range []string{"does not end with its digest line", "digest does not match", "CRLF line ends"} {
			u := sweep.Unknown[i]
			if u.Path != checkouts[i+1] || u.FormatVersion != 7 || !strings.Contains(u.Reason, "its record is broken") || !strings.Contains(u.Reason, want) {
				t.Fatalf("unknown %d = %+v, want the broken record of %s: %s", i, u, checkouts[i+1], want)
			}
		}
	})
}
