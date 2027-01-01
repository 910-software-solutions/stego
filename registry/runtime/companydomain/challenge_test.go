package companydomain

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsServer is a DNS server on the loopback address that knows the TXT values of some names. It answers with fault,
// when that is not success, and NXDOMAIN for each other name.
type dnsServer struct {
	mu    sync.Mutex
	txt   map[string][]string
	alias map[string]string
	fault dnsmessage.RCode
	asked []string
}

// serve starts s and gives a resolver that asks it and nothing else.
func (s *dnsServer) serve(t *testing.T) *net.Resolver {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		packet := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(packet)
			if err != nil {
				return
			}
			if answer, err := s.answer(packet[:n]); err == nil {
				_, _ = conn.WriteTo(answer, from)
			}
		}
	}()
	address := conn.LocalAddr().String()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", address)
	}}
}

func (s *dnsServer) answer(packet []byte) ([]byte, error) {
	var m dnsmessage.Message
	if err := m.Unpack(packet); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	question := m.Questions[0]
	name := question.Name.String()
	s.asked = append(s.asked, name)
	m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
	owner := question.Name
	if to, ok := s.alias[name]; ok {
		target := dnsmessage.MustNewName(to)
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: owner, Class: dnsmessage.ClassINET, TTL: 1},
			Body: &dnsmessage.CNAMEResource{CNAME: target}})
		owner, name = target, to
	}
	values, known := s.txt[name]
	switch {
	case s.fault != dnsmessage.RCodeSuccess:
		m.RCode = s.fault
	case !known:
		m.RCode = dnsmessage.RCodeNameError
	}
	for _, value := range values {
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: owner, Class: dnsmessage.ClassINET, TTL: 1},
			Body: &dnsmessage.TXTResource{TXT: []string{value}}})
	}
	return m.Pack()
}

func (s *dnsServer) set(name string, values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.txt = map[string][]string{name + ".": values}
}

func challenge(t *testing.T, service, domain string) Challenge {
	t.Helper()
	d, err := Parse(domain)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewChallenge(service, d)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestChallenge(t *testing.T) {
	t.Run("ST-SUP-RP36-LC01-T01 A record names the service and the domain with a new token, and a public suffix gets none", func(t *testing.T) {
		t.Run("The record names the service and the domain, and each token is new", func(t *testing.T) {
			a, b := challenge(t, "docs", "corp.example.com"), challenge(t, "docs", "corp.example.com")
			if a.Name != "_docs-challenge.corp.example.com" || len(a.Token) != 43 || a.Token == b.Token || a.Value() != "token="+a.Token+" expiry=never" {
				t.Errorf("got %+v and %+v", a, b)
			}
		})
		t.Run("A long service name is cut to one label, and a wrong one is refused", func(t *testing.T) {
			c := challenge(t, strings.Repeat("a", 51)+"-"+strings.Repeat("b", 40), "corp.com")
			if label, _, _ := strings.Cut(c.Name, "."); label != "_"+strings.Repeat("a", 51)+"-challenge" {
				t.Errorf("got %s", c.Name)
			}
			for _, service := range []string{"", "-docs", "docs-", "Docs", "a.b", "a_b", "a b"} {
				if _, err := NewChallenge(service, Domain{name: "corp.com"}); !errors.Is(err, ErrLabel) {
					t.Errorf("%q: %v", service, err)
				}
			}
		})
		t.Run("Nobody gets a challenge for a public suffix", func(t *testing.T) {
			if _, err := NewChallenge("docs", Domain{name: "co.uk"}); !errors.Is(err, ErrPublicSuffix) {
				t.Error(err)
			}
		})
	})
}

func TestSeen(t *testing.T) {
	t.Run("ST-SUP-RP36-LC01-T02 The record proves the domain, its absence and a silent DNS are told apart", func(t *testing.T) {
		c := challenge(t, "docs", "corp.com")
		other := challenge(t, "docs", "corp.com")
		t.Run("The record proves the domain while it is there, beside the records of others", func(t *testing.T) {
			s := &dnsServer{}
			r := s.serve(t)
			for _, step := range []struct {
				values []string
				want   bool
			}{
				{[]string{c.Value()}, true}, {[]string{"v=spf1 -all", other.Value(), c.Value()}, true}, {[]string{`"` + c.Value() + `"`}, true},
				{[]string{"TOKEN=" + c.Token}, true}, {[]string{"token=" + c.Token + " note=x Expiry=Never"}, true},
				{[]string{other.Value()}, false}, {[]string{c.Token}, false}, {[]string{"token=" + strings.ToLower(c.Token)}, false},
				{[]string{"note=x token=" + c.Token}, false}, {[]string{"token=" + c.Token + "x"}, false}, {[]string{"token=" + c.Token + " expiry=2020-01-01"}, false},
				{[]string{c.ValueUntil(time.Now().Add(time.Hour))}, true}, {[]string{c.ValueUntil(time.Now().Add(-time.Hour))}, false},
				{[]string{"token="}, false}, {[]string{`"`}, false}, {[]string{" "}, false}, {nil, false},
			} {
				s.set(c.Name, step.values...)
				if got, err := Seen(t.Context(), r, c); got != step.want || err != nil {
					t.Errorf("%q: %v, %v", step.values, got, err)
				}
			}
		})
		t.Run("A name that does not exist is not seen, and only that name is asked", func(t *testing.T) {
			s := &dnsServer{}
			if got, err := Seen(t.Context(), s.serve(t), c); got || err != nil {
				t.Errorf("got %v, %v", got, err)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, name := range s.asked {
				if name != c.Name+"." {
					t.Errorf("asked for %s", name)
				}
			}
		})
		t.Run("A record of the domain above does not prove the domain", func(t *testing.T) {
			s, below := &dnsServer{}, challenge(t, "docs", "eu.corp.com")
			s.set(c.Name, below.Value())
			if got, err := Seen(t.Context(), s.serve(t), below); got || err != nil {
				t.Errorf("got %v, %v", got, err)
			}
		})
		t.Run("DNS that gives no answer is no word on the domain", func(t *testing.T) {
			s := &dnsServer{fault: dnsmessage.RCodeServerFailure}
			if got, err := Seen(t.Context(), s.serve(t), c); got || !errors.Is(err, ErrLookup) || strings.Contains(err.Error(), "corp") {
				t.Errorf("got %v, %v", got, err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if got, err := Seen(ctx, (&dnsServer{}).serve(t), c); got || !errors.Is(err, ErrLookup) {
				t.Errorf("an ended context: %v, %v", got, err)
			}
		})
		t.Run("An empty challenge is never seen", func(t *testing.T) {
			s := &dnsServer{}
			s.set(c.Name, "token=", "")
			if got, err := Seen(t.Context(), s.serve(t), Challenge{Name: c.Name}); got || err == nil {
				t.Errorf("got %v, %v", got, err)
			}
		})
	})
}
