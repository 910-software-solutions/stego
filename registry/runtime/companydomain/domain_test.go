package companydomain

import (
	"errors"
	"strings"
	"testing"
)

func TestDomain(t *testing.T) {
	t.Run("ST-SUP-RP36-LC02-T01 Two spellings of a domain are equal, and a public suffix and a text that is no domain are refused", func(t *testing.T) {
		t.Run("Two spellings of one domain are equal, and a subdomain is another domain", func(t *testing.T) {
			for text, want := range map[string]string{
				"CarolinaStreetscapes.com": "carolinastreetscapes.com", "bücher.example": "xn--bcher-kva.example",
				"XN--BCHER-KVA.example": "xn--bcher-kva.example", "eu.corp.example": "eu.corp.example",
			} {
				d, err := Parse(text)
				if err != nil || d.String() != want {
					t.Errorf("Parse(%q) = %q, %v; want %q", text, d, err, want)
				}
			}
		})
		t.Run("A text that is no domain is refused, and the error does not hold it", func(t *testing.T) {
			for _, text := range []string{"", ".", "com", "corp.example.", ".corp.example", "a..example", "corp example.com", "http://corp.example",
				"corp.example/x", "*.corp.example", "_x.corp.example", "-a.example", "10.0.0.1", "::1", "corp.example\n", "a@corp.example",
				strings.Repeat("a", 64) + ".example", strings.Repeat("abcdefg.", 32) + "example"} {
				d, err := Parse(text)
				if !errors.Is(err, ErrDomain) || !d.IsZero() || err.Error() != ErrDomain.Error() {
					t.Errorf("Parse(%q) = %q, %v", text, d, err)
				}
			}
		})
		t.Run("A claim takes ASCII only", func(t *testing.T) {
			for _, text := range []string{"ｃorp.example", "bücher.example", "corp。example", "corp.example\u200b", " corp.example"} {
				if d, err := ParseASCII(text); err == nil {
					t.Errorf("ParseASCII(%q) = %q", text, d)
				}
			}
		})
		t.Run("No company owns a public suffix or a name of a private network", func(t *testing.T) {
			for _, text := range []string{"co.uk", "github.io", "corp.local", "db.svc.cluster.internal", "server.lan"} {
				d, err := Parse(text)
				if err != nil {
					t.Fatal(err)
				}
				if err := d.Ownable(); !errors.Is(err, ErrPublicSuffix) {
					t.Errorf("%s: %v", text, err)
				}
			}
			for _, text := range []string{"corp.co.uk", "carolinastreetscapes.com", "eu.corp.com", "corp.github.io"} {
				d, err := Parse(text)
				if err != nil || d.Ownable() != nil {
					t.Errorf("%s: %v, %v", text, err, d.Ownable())
				}
			}
			if err := (Domain{}).Ownable(); !errors.Is(err, ErrDomain) {
				t.Errorf("the zero domain: %v", err)
			}
		})
	})
}

func TestOfAddress(t *testing.T) {
	t.Run("ST-SUP-RP36-LC02-T02 The domain of an address is what follows its one @", func(t *testing.T) {
		t.Run("The domain of an address is what follows its one @", func(t *testing.T) {
			if d, ok := OfAddress("Ann.Lee+x@Corp.Example"); !ok || d.String() != "corp.example" {
				t.Errorf("got %q, %v", d, ok)
			}
		})
		t.Run("An address that two readers can read in two ways is refused", func(t *testing.T) {
			for _, address := range []string{"", "corp.example", "@corp.example", "ann@", "ann@corp.example@evil.example", `"ann@corp.example"@evil.example`,
				"ann@evil.example (@corp.example)", "ann@corp.example,x@evil.example", "Ann <ann@corp.example>", "ann@corp.example>", "ann@[10.0.0.1]",
				"ann @corp.example", "ann@corp.example ", "ann@corp.example\x00", "ann@corp.example.", strings.Repeat("a", 250) + "@corp.example"} {
				if d, ok := OfAddress(address); ok {
					t.Errorf("OfAddress(%q) = %q", address, d)
				}
			}
		})
	})
}
