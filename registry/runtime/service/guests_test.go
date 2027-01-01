package service

import (
	"errors"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestShareSettings(t *testing.T) {
	t.Run("ST-SUP-RP04-LC23-T07 The settings of the service give the most shares of a person and the most tenants of them, and a number out of range stops the start", func(t *testing.T) {
		for _, s := range []struct {
			name         string
			preset, most int
		}{{PersonSharesSetting, tenant.DefaultPersonShares, tenant.MaxPersonShares}, {ShareTenantsSetting, tenant.DefaultShareTenants, tenant.MaxShareTenants}} {
			if got, err := shareSetting(s.name, s.preset, s.most); err != nil || got != s.preset {
				t.Errorf("%s with no value gives %d, %v", s.name, got, err)
			}
			t.Setenv(s.name, "7")
			if got, err := shareSetting(s.name, s.preset, s.most); err != nil || got != 7 {
				t.Errorf("%s=7 gives %d, %v", s.name, got, err)
			}
			for _, bad := range []string{"0", "-1", "07", "x", "1000000"} {
				t.Setenv(s.name, bad)
				var refused *SettingError
				if _, err := shareSetting(s.name, s.preset, s.most); !errors.As(err, &refused) || refused.Variable != s.name || refused.Component != "tenancy" {
					t.Errorf("%s=%s gives %v", s.name, bad, err)
				}
			}
		}
	})
}
