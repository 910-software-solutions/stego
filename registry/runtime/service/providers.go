package service

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/health"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// ProvidersFileSetting is the YAML file of the sign-in providers of a service whose declaration leaves them to the
// deployment (Auth.ProviderList, ST-SUP-RP14-LC24). The settings of one provider, such as IssuerSetting, then have no
// value.
const ProvidersFileSetting = "STEGO_SIGN_IN_PROVIDERS_FILE"

// SignInProvider is one entry of the file of ProvidersFileSetting.
type SignInProvider = authn.ProviderEntry

// readProviders reads the list of the sign-in providers from the file of ProvidersFileSetting (authn.ParseProviders).
// Each refusal is a *SettingError that names the setting and the place in the list, and no value of the file
// (ST-SUP-RP14-LC24).
func readProviders() ([]SignInProvider, error) {
	path, err := required(ProvidersFileSetting)
	if err != nil {
		return nil, err
	}
	data, err := settingFile(ProvidersFileSetting, path)
	if err != nil {
		return nil, err
	}
	providers, err := authn.ParseProviders(data)
	if err != nil {
		return nil, settingError(ProvidersFileSetting, err.Error())
	}
	return providers, nil
}

// issuers gives the issuers whose people the service lets in, in the order of the settings.
func (s Settings) issuers() []string {
	if len(s.Providers) == 0 {
		return []string{s.Issuer}
	}
	issuers := make([]string, len(s.Providers))
	for i, p := range s.Providers {
		issuers[i] = p.Issuer
	}
	return issuers
}

// soleIssuer gives the issuer of a person whom the deployment names with a subject alone: the issuer of the one provider
// of the service. With more than one provider such a person is nobody, because each provider gives its own subjects.
func soleIssuer(stated Auth) (string, error) {
	if !stated.ProviderList {
		issuer, err := declared(IssuerSetting, stated.Issuer)
		return issuer, ofComponent(err, stated)
	}
	providers, err := readProviders()
	if err != nil {
		return "", ofComponent(err, stated)
	}
	if len(providers) > 1 {
		return "", errManyIssuers
	}
	return providers[0].Issuer, nil
}

// errManyIssuers is the refusal of a person with no issuer in a service with more than one provider.
var errManyIssuers = errors.New("service: a person with no issuer in a service with more than one sign-in provider")

// ProviderAwayEvent is the event name of the line of a provider whose keys did not load at the start.
// docs/operations.md describes it.
const ProviderAwayEvent = "authn.provider.away"

// loadKeys loads the key set of each provider of the settings, all at one time. A provider of a list that is away does
// not stop the start: it writes one line, and its keys load when a token asks for them. The start is refused when no
// provider has keys, as with the one provider of the settings, because then nobody can use the service. Its error is
// then that of a provider that is down, when one is, whatever the order of the list: that provider can come back, so
// the start waits, and the line of each other provider tells its fault. quiet writes no line, for a start that asks
// the providers again and again.
func loadKeys(ctx context.Context, s Settings, timed func(string, time.Duration), quiet bool) (*keySets, error) {
	sources := []authn.KeySource{keySource(s)}
	if len(s.Providers) > 0 {
		sources = sources[:0]
		for _, p := range s.Providers {
			sources = append(sources, p.KeySource())
		}
	}
	sets, errs := make([]*authn.KeySet, len(sources)), make([]error, len(sources))
	var loads sync.WaitGroup
	for i, source := range sources {
		source.Timed = timed
		loads.Go(func() { sets[i], errs[i] = authn.NewKeySet(ctx, source) })
	}
	loads.Wait()
	err := errors.Join(errs...)
	away := 0
	var nobody error // why no provider has keys
	for i := range s.Providers {
		if errs[i] != nil {
			continue
		}
		if missing := sets[i].Missing(); missing != nil {
			away++
			// The remedy tells a wrong issuer in the list from a provider that is down.
			var fault interface{ FaultRemedy() string }
			remedy := ""
			if errors.As(missing, &fault) {
				remedy = fault.FaultRemedy()
			}
			if !quiet {
				slog.WarnContext(ctx, "authn: a sign-in provider is away, and its people cannot use the service until it is back",
					otel.SlogEventKey, ProviderAwayEvent, "provider", s.Providers[i].Name, "error", missing.Error(), "remedy", remedy)
			}
			if nobody == nil || !health.Transient(nobody) && health.Transient(missing) {
				nobody = missing
			}
		}
	}
	if err == nil && away == len(sets) {
		err = nobody
	}
	if err != nil {
		(&keySets{sets}).stop()
		return nil, err
	}
	return &keySets{sets}, nil
}

// keySets are the key sets of the providers of the settings, in their order.
type keySets struct{ of []*authn.KeySet }

// stop stops each key set; nil has none.
func (k *keySets) stop() {
	if k == nil {
		return
	}
	for _, set := range k.of {
		set.Stop()
	}
}
