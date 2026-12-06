package types

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/nametype"
)

func TestMITParsePrincipalName(t *testing.T) {
	t.Parallel()

	for i, c := range loadMITPrincipals(t).Principals {
		t.Run(fmt.Sprintf("%02d", i), func(t *testing.T) {
			t.Parallel()

			pn, realm, err := ParsePrincipalName(c.In)

			if !c.Default.ok() {
				assert.Error(t, err, "input %q: MIT: %s; ParsePrincipalName: components %q realm %q", c.In, c.Default.Error, pn.NameString, realm)

				return
			}

			require.NoError(t, err, c.In)
			assert.Equal(t, c.Default.Components, mitVisibleComponents(pn.NameString), "components of %q", c.In)
			assert.Equal(t, c.explicitRealm(), realm, "realm of %q", c.In)
		})
	}
}

func TestMITParseSPNStringNameType(t *testing.T) {
	t.Parallel()

	for i, c := range loadMITPrincipals(t).Principals {
		if !c.Default.ok() {
			continue
		}

		t.Run(fmt.Sprintf("%02d", i), func(t *testing.T) {
			t.Parallel()

			pn, _ := ParseSPNString(c.In)

			assert.Equal(t, c.Default.Type, pn.NameType, "name type of %q", c.In)
		})
	}
}

func TestMITParseSPNStringOfUnparsedName(t *testing.T) {
	t.Parallel()

	for i, c := range loadMITPrincipals(t).Principals {
		for flags, r := range c.results() {
			if !r.ok() {
				continue
			}

			t.Run(fmt.Sprintf("%02d/%s", i, flags), func(t *testing.T) {
				t.Parallel()

				pn, realm := ParseSPNString(r.Unparsed)

				assert.Equal(t, r.Components, mitVisibleComponents(pn.NameString), "components of %q (unparsed from %q with %s)", r.Unparsed, c.In, flags)
				assert.Equal(t, r.Realm, realm, "realm of %q (unparsed from %q with %s)", r.Unparsed, c.In, flags)
			})
		}
	}
}

func TestMITNewPrincipalName(t *testing.T) {
	t.Parallel()

	for i, c := range loadMITPrincipals(t).Principals {
		if !c.NoRealm.ok() {
			continue
		}

		t.Run(fmt.Sprintf("%02d", i), func(t *testing.T) {
			t.Parallel()

			pn := NewPrincipalName(nametype.KRB_NT_PRINCIPAL, c.In)

			assert.Equal(t, c.NoRealm.Components, mitVisibleComponents(pn.NameString), "components of %q", c.In)
		})
	}
}

func TestMITPrincipalNameString(t *testing.T) {
	t.Parallel()

	for i, c := range loadMITPrincipals(t).Principals {
		for flags, r := range c.results() {
			if !r.ok() || r.lossy() {
				continue
			}

			t.Run(fmt.Sprintf("%02d/%s", i, flags), func(t *testing.T) {
				t.Parallel()

				pn := PrincipalName{NameType: r.Type, NameString: r.Components}

				assert.Equal(t, r.Unparsed, pn.PrincipalNameStringWithRealm(r.Realm), "components %q realm %q (parsed from %q with %s)", r.Components, r.Realm, c.In, flags)
			})
		}
	}
}

type mitPrincipals struct {
	DefaultRealm string             `json:"default_realm"`
	Principals   []mitPrincipalCase `json:"principals"`
}

type mitPrincipalCase struct {
	In           string         `json:"in"`
	Default      mitParseResult `json:"default"`
	NoRealm      mitParseResult `json:"no_realm"`
	RequireRealm mitParseResult `json:"require_realm"`
	Enterprise   mitParseResult `json:"enterprise"`
}

type mitParseResult struct {
	Code       int64    `json:"code"`
	Error      string   `json:"error"`
	Type       int32    `json:"type"`
	Realm      string   `json:"realm"`
	Components []string `json:"components"`
	Unparsed   string   `json:"unparsed"`
}

func (r mitParseResult) ok() bool {
	return r.Code == 0
}

func (r mitParseResult) lossy() bool {
	return strings.Contains(r.Unparsed, `\0`)
}

func (c mitPrincipalCase) explicitRealm() string {
	if c.RequireRealm.ok() {
		return c.RequireRealm.Realm
	}

	return ""
}

func (c mitPrincipalCase) results() map[string]mitParseResult {
	return map[string]mitParseResult{
		"default":       c.Default,
		"no_realm":      c.NoRealm,
		"require_realm": c.RequireRealm,
		"enterprise":    c.Enterprise,
	}
}

func mitVisibleComponents(components []string) []string {
	visible := make([]string, len(components))

	for i, component := range components {
		visible[i], _, _ = strings.Cut(component, "\x00")
	}

	return visible
}

func loadMITPrincipals(t *testing.T) mitPrincipals {
	t.Helper()

	data, err := os.ReadFile("../test/testdata/mit/principals.json")
	require.NoError(t, err)

	var fixture mitPrincipals

	require.NoError(t, json.Unmarshal(data, &fixture))
	require.Equal(t, "KRBTEST.COM", fixture.DefaultRealm)
	require.NotEmpty(t, fixture.Principals)

	return fixture
}
