package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
)

func TestFormerSettings(t *testing.T) {
	const first, second, third = "https://idm.example/client/1", "https://idm.example/client/2", "https://sso.example/client/3"
	day := 24 * time.Hour
	at := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339) }
	for name, value := range map[string]string{DatabaseURLSetting: "postgres://rt@db/app", DatabaseURLFileSetting: "", AudienceSetting: "",
		KeysURLSetting: "", KeysFileSetting: "", CAFileSetting: "", SpiceDBEndpointSetting: "127.0.0.1:50051",
		SpiceDBKeyFileSetting: writeFile(t, "spicedb.key", []byte("key")), SpiceDBInsecureLoopbackSetting: "", SpiceDBCAFileSetting: "", VersionSetting: ""} {
		t.Setenv(name, value)
	}
	type env [6]string // the issuer, the known-as issuer, the issuer that it is for, the former issuer, its audience, its end time
	read := func(t *testing.T, stated Auth, e env) (Settings, error) {
		for i, name := range []string{IssuerSetting, KnownAsSetting, KnownAsForSetting, FormerIssuerSetting, FormerAudienceSetting, FormerUntilSetting} {
			t.Setenv(name, e[i])
		}
		stated.Audience, stated.Component = "orders", "oidc-auth"
		return ReadModeSettings(stated, false)
	}
	discovery := Auth{Discovery: true}

	t.Run("ST-SUP-RP13-LC26-T04 The settings of a former issuer are refused at the setting at fault", func(t *testing.T) {
		until := at(30 * day)
		declared := Auth{Discovery: true, Issuer: second, KnownAs: first, KnownAsFor: second, FormerIssuer: first, FormerUntil: until}
		for name, c := range map[string]struct {
			stated   Auth
			env      env
			audience string
		}{
			"the deployment":                      {discovery, env{second, first, second, first, "", until}, "orders"},
			"the deployment with an audience":     {discovery, env{second, first, second, first, "before", until}, "before"},
			"the declaration":                     {declared, env{}, "orders"},
			"the declaration and the same values": {declared, env{second, first, second, first, "", until}, "orders"},
			"a second move":                       {discovery, env{third, first, third, second, "", at(90*day - time.Minute)}, "orders"},
		} {
			if s, err := read(t, c.stated, c.env); err != nil || s.Former.Issuer == "" || s.Former.Audience != c.audience || s.Former.Until.IsZero() || s.FormerEnded {
				t.Errorf("%s gave %+v, %v, want the audience %s", name, s.Former, err, c.audience)
			}
		}
		if s, err := read(t, discovery, env{second, first, second}); err != nil || s.Former != (authn.Former{}) || s.FormerEnded {
			t.Errorf("no former issuer gave %+v, %v", s.Former, err)
		}
		for name, c := range map[string]struct {
			stated   Auth
			env      env
			variable string
		}{
			"91 days":                                {discovery, env{second, first, second, first, "", at(91 * day)}, FormerUntilSetting},
			"no end time":                            {discovery, env{second, first, second, first, "", ""}, FormerUntilSetting},
			"a date with no time":                    {discovery, env{second, first, second, first, "", "2027-03-01"}, FormerUntilSetting},
			"an end time alone":                      {discovery, env{second, first, second, "", "", until}, FormerIssuerSetting},
			"an audience alone":                      {discovery, env{second, first, second, "", "before", ""}, FormerIssuerSetting},
			"no known-as issuer":                     {discovery, env{second, "", "", first, "", until}, FormerIssuerSetting},
			"the present issuer":                     {discovery, env{second, first, second, second, "", until}, FormerIssuerSetting},
			"an http issuer":                         {discovery, env{second, first, second, "http://idm.example/client/1", "", until}, FormerIssuerSetting},
			"a former issuer beside a stated issuer": {Auth{Discovery: true, Issuer: second, KnownAs: first, KnownAsFor: second}, env{"", "", "", first, "", until}, FormerIssuerSetting},
			"another end time than the stated one":   {declared, env{"", "", "", "", "", at(31 * day)}, FormerUntilSetting},
			"another audience than the stated one":   {declared, env{"", "", "", "", "before", ""}, FormerAudienceSetting},
			"another issuer than the stated one":     {declared, env{"", "", "", third, "", ""}, FormerIssuerSetting},
		} {
			_, err := read(t, c.stated, c.env)
			var setting *SettingError
			if !errors.As(err, &setting) || setting.Variable != c.variable || setting.Component != "oidc-auth" || strings.Contains(err.Error(), ".example") {
				t.Errorf("%s gave %v, want a refusal of %s of oidc-auth with no value", name, err, c.variable)
			}
		}
		// The keys of a former issuer come from its discovery document only.
		t.Setenv(KeysURLSetting, "https://idm.example/keys")
		var setting *SettingError
		if _, err := read(t, Auth{}, env{second, first, second, first, "", until}); !errors.As(err, &setting) || setting.Variable != FormerIssuerSetting {
			t.Errorf("a former issuer with no discovery gave %v, want a refusal of %s", err, FormerIssuerSetting)
		}
	})
}

// TestFormerStart starts a service whose former issuer answers, is dead, and has an end time that is past.
func TestFormerStart(t *testing.T) {
	endpoint, key := startSpiceDB(t)
	f := newFixture(t)
	ctx := context.Background()
	spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
	if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
		t.Fatal(err)
	}
	server := authntest.NewServer(t)
	signing := authntest.NewKey(t, "k1")
	server.Publish(signing)
	// The test server names the issuer of the request in its discovery document, so one server is both issuers.
	issuer, before := server.Issuer("/client/2"), server.Issuer("/client/1")
	dead := authntest.NewServer(t)
	dead.Fail(503)
	dead.SetDiscovery([]byte("{"))
	for name, c := range map[string]struct {
		former   string
		until    time.Duration
		accepted bool
		event    string
	}{
		"answers":              {before, time.Hour, true, ""},
		"is dead":              {dead.Issuer("/client/1"), time.Hour, false, FormerRefusedEvent},
		"has a past end time":  {before, -time.Hour, false, FormerEndedEvent},
		"is dead and has gone": {dead.Issuer("/client/1"), -time.Hour, false, FormerEndedEvent},
	} {
		t.Run("ST-SUP-RP13-LC26-T05 A service starts when its former issuer "+name, func(t *testing.T) {
			settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: issuer, KnownAs: authn.KnownAs{Issuer: before, For: issuer}, Audience: "todo",
				Discovery: true, CAFile: server.CAFile(t), AuthComponent: "oidc-auth", SpiceDB: spice, CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0",
				Former: authn.Former{Issuer: c.former, Audience: "todo", Until: time.Now().Add(c.until)}, FormerEnded: c.until < 0}
			requests := dead.Discoveries()
			logs, _ := startCaptured(t, func() {
				svc, err := New(ctx, settings, parts(nil, nil))
				if err != nil {
					t.Errorf("the start is refused: %v", err)
					return
				}
				defer svc.Close()
				verify := func(issuer string) error {
					claims := authntest.Claims(issuer, "todo", "ann", time.Now())
					claims["tenant"] = "acme"
					_, err := svc.Verifier().Verify(ctx, authntest.Mint(t, authntest.Header("k1"), claims, signing))
					return err
				}
				if err := verify(issuer); err != nil {
					t.Errorf("a token of the issuer gave %v", err)
				}
				if err := verify(c.former); (err == nil) != c.accepted {
					t.Errorf("a token of the former issuer gave %v, want it accepted %t", err, c.accepted)
				}
			})
			warnings := strings.Count(logs, FormerRefusedEvent) + strings.Count(logs, FormerEndedEvent)
			if c.event == "" && warnings != 0 || c.event != "" && (warnings != 1 || !strings.Contains(logs, c.event)) {
				t.Errorf("the start wrote %d lines of the former issuer, want one of %q:\n%s", warnings, c.event, logs)
			}
			if strings.Contains(logs, "127.0.0.1") && strings.Contains(logs, "/client/") {
				t.Errorf("the log holds a URL of an issuer:\n%s", logs)
			}
			if c.until < 0 && dead.Discoveries() != requests {
				t.Error("the start asked a former issuer whose end time is past")
			}
		})
	}
}
