// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package credentials provides credentials management for Kerberos 5 authentication.
package credentials

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/types"
)

const (
	// AttributeKeyADCredentials assigned number for AD credentials.
	AttributeKeyADCredentials = "krb5AttributeKeyADCredentials"
	// AttributeKeyDelegatedCredentials assigned number for a credential delegated by the client.
	AttributeKeyDelegatedCredentials = "krb5AttributeKeyDelegatedCredentials"
)

// Credentials struct for a user.
// Contains either a keytab, password or both.
// Keytabs are used over passwords if both are defined.
//
// MISS ASVS v5.0.0-11.7.2, v5.0.0-13.3.3: Secrets should be kept in an isolated module and exposed as briefly as
// possible. The password and the keys are held in the memory of the process for as long as the credentials exist.
type Credentials struct {
	username        string
	displayName     string
	realm           string
	cname           types.PrincipalName
	keytab          *keytab.Keytab
	password        string
	attributes      map[string]any
	validUntil      time.Time
	authenticated   bool
	human           bool
	authTime        time.Time
	groupMembership map[string]bool
	sessionID       string
}

// marshalCredentials is used to enable marshaling and unmarshalling of credentials
// without having exported fields on the Credentials struct.
//
// ASVS v5.0.0-14.2.6, v5.0.0-16.2.5: Only whether there is a password or a keytab is output, never the secrets.
type marshalCredentials struct {
	Username        string
	DisplayName     string
	Realm           string
	CName           types.PrincipalName `json:"-"`
	Keytab          bool
	Password        bool
	Attributes      map[string]any `json:"-"`
	ValidUntil      time.Time
	Authenticated   bool
	Human           bool
	AuthTime        time.Time
	GroupMembership map[string]bool `json:"-"`
	SessionID       string
}

// ADCredentials contains information obtained from the PAC.
//
// ASVS v5.0.0-15.3.1: Only the fields of the PAC that an application needs are passed on.
type ADCredentials struct {
	EffectiveName       string
	FullName            string
	UserID              int
	PrimaryGroupID      int
	LogOnTime           time.Time
	LogOffTime          time.Time
	PasswordLastSet     time.Time
	GroupMembershipSIDs []string
	LogonDomainName     string
	LogonDomainID       string
	LogonServer         string
	DelegatedThrough    []string
}

// New creates a new Credentials instance.
func New(username string, realm string) *Credentials {
	return &Credentials{
		username:        username,
		displayName:     username,
		realm:           realm,
		cname:           types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, username),
		keytab:          keytab.New(),
		attributes:      make(map[string]any),
		groupMembership: make(map[string]bool),
		// MISS ASVS v5.0.0-7.2.3, v5.0.0-11.5.1: An identifier of a session should have at least 128 bits of entropy
		// from a CSPRNG. This is from crypto/rand, but a version 4 UUID only has 122 random bits.
		sessionID: uuid.Must(uuid.NewRandom()).String(),
		human:     true,
	}
}

// NewFromPrincipalName creates a new Credentials instance with the user details provides as a PrincipalName type.
func NewFromPrincipalName(cname types.PrincipalName, realm string) *Credentials {
	c := New(cname.PrincipalNameString(), realm)
	c.cname = cname

	return c
}

// WithKeytab sets the Keytab in the Credentials struct.
func (c *Credentials) WithKeytab(kt *keytab.Keytab) *Credentials {
	c.keytab = kt
	c.password = ""

	return c
}

// Keytab returns the credential's Keytab.
func (c *Credentials) Keytab() *keytab.Keytab {
	return c.keytab
}

// HasKeytab queries if the Credentials has a keytab defined.
func (c *Credentials) HasKeytab() bool {
	if c.keytab != nil && len(c.keytab.Entries) > 0 {
		return true
	}

	return false
}

// WithPassword sets the password in the Credentials struct.
func (c *Credentials) WithPassword(password string) *Credentials {
	c.password = password
	c.keytab = keytab.New()

	return c
}

// Password returns the credential's password.
func (c *Credentials) Password() string {
	return c.password
}

// HasPassword queries if the Credentials has a password defined.
func (c *Credentials) HasPassword() bool {
	return c.password != ""
}

// SetValidUntil sets the expiry time of the credentials.
func (c *Credentials) SetValidUntil(t time.Time) {
	c.validUntil = t
}

// SetADCredentials adds ADCredentials attributes to the credentials.
//
// ASVS v5.0.0-8.3.1: The groups used for authorization come from the PAC that the KDC issued, not from the client.
func (c *Credentials) SetADCredentials(a ADCredentials) {
	c.SetAttribute(AttributeKeyADCredentials, a)

	if a.FullName != "" {
		c.SetDisplayName(a.FullName)
	}

	if a.EffectiveName != "" {
		c.SetUserName(a.EffectiveName)
	}

	for i := range a.GroupMembershipSIDs {
		c.AddAuthzAttribute(a.GroupMembershipSIDs[i])
	}
}

// GetADCredentials returns ADCredentials attributes sorted in the credential.
func (c *Credentials) GetADCredentials() ADCredentials {
	if a, ok := c.attributes[AttributeKeyADCredentials].(ADCredentials); ok {
		return a
	}

	return ADCredentials{}
}

// SetDelegatedCredentials attaches the credential cache a client delegated to this service in its AP_REQ, as
// described by RFC 4121 Section 4.1.1. Pass it to client.NewFromCCache to act as that client.
//
// Delegation grants complete use of the client's identity, so treat the contents as the secret they are.
//
// The cache's default principal is asserted by the peer, not by the KDC. It is the pname and prealm of the
// delegated KRB_CRED, all of which the initiator chose, whereas this credential's CName and CRealm come from the
// KDC-sealed encrypted part of the AP_REQ ticket. Nothing compares the two, matching MIT's rd_cred.c, and a forged
// ticket is useless without the session key that goes with it. It is still the caller's business if the two differ:
// authorising on UserName and then acting through DelegatedCredentials may act as a principal other than the one
// that was authorised.
//
// MISS ASVS v5.0.0-2.2.3, v5.0.0-8.3.3: Related data should be consistent, and access based on the user that was
// authenticated. The name in the delegated credentials is chosen by the client and not compared with that of its
// ticket.
func (c *Credentials) SetDelegatedCredentials(cc *CCache) {
	c.SetAttribute(AttributeKeyDelegatedCredentials, cc)
}

// DelegatedCredentials returns the credential cache the client delegated, and whether one was delegated at all.
//
// The principal named in the cache is asserted by the peer rather than vouched for by the KDC; see
// SetDelegatedCredentials for what that does and does not mean.
func (c *Credentials) DelegatedCredentials() (*CCache, bool) {
	cc, ok := c.attributes[AttributeKeyDelegatedCredentials].(*CCache)

	return cc, ok
}

// Methods to implement goidentity.Identity interface.

// UserName returns the credential's username.
func (c *Credentials) UserName() string {
	return c.username
}

// SetUserName sets the username value on the credential.
func (c *Credentials) SetUserName(s string) {
	c.username = s
}

// CName returns the credential's client principal name.
func (c *Credentials) CName() types.PrincipalName {
	return c.cname
}

// SetCName sets the client principal name on the credential.
func (c *Credentials) SetCName(pn types.PrincipalName) {
	c.cname = pn
}

// Domain returns the credential's domain.
//
// ASVS v5.0.0-6.8.1: The realm is the namespace of a user name. An application with users of several realms has to
// compare both.
func (c *Credentials) Domain() string {
	return c.realm
}

// SetDomain sets the domain value on the credential.
func (c *Credentials) SetDomain(s string) {
	c.realm = s
}

// Realm returns the credential's realm. Same as the domain.
func (c *Credentials) Realm() string {
	return c.Domain()
}

// SetRealm sets the realm value on the credential. Same as the domain.
func (c *Credentials) SetRealm(s string) {
	c.SetDomain(s)
}

// DisplayName returns the credential's display name.
func (c *Credentials) DisplayName() string {
	return c.displayName
}

// SetDisplayName sets the display name value on the credential.
func (c *Credentials) SetDisplayName(s string) {
	c.displayName = s
}

// Human returns if the  credential represents a human or not.
func (c *Credentials) Human() bool {
	return c.human
}

// SetHuman sets the credential as human.
func (c *Credentials) SetHuman(b bool) {
	c.human = b
}

// AuthTime returns the time the credential was authenticated.
func (c *Credentials) AuthTime() time.Time {
	return c.authTime
}

// SetAuthTime sets the time the credential was authenticated.
func (c *Credentials) SetAuthTime(t time.Time) {
	c.authTime = t
}

// AuthzAttributes returns the credentials authorizing attributes.
func (c *Credentials) AuthzAttributes() []string {
	s := make([]string, len(c.groupMembership))

	i := 0
	for a := range c.groupMembership {
		s[i] = a
		i++
	}

	return s
}

// Authenticated indicates if the credential has been successfully authenticated or not.
func (c *Credentials) Authenticated() bool {
	return c.authenticated
}

// SetAuthenticated sets the credential as having been successfully authenticated.
func (c *Credentials) SetAuthenticated(b bool) {
	c.authenticated = b
}

// AddAuthzAttribute adds an authorization attribute to the credential.
//
// MISS ASVS v5.0.0-15.4.1: Shared state should be synchronized. The attributes and groups are maps without a lock, so
// credentials that are changed must not be used by several goroutines.
func (c *Credentials) AddAuthzAttribute(a string) {
	c.groupMembership[a] = true
}

// RemoveAuthzAttribute removes an authorization attribute from the credential.
func (c *Credentials) RemoveAuthzAttribute(a string) {
	if _, ok := c.groupMembership[a]; !ok {
		return
	}

	delete(c.groupMembership, a)
}

// EnableAuthzAttribute toggles an authorization attribute to an enabled state on the credential.
func (c *Credentials) EnableAuthzAttribute(a string) {
	if enabled, ok := c.groupMembership[a]; ok && !enabled {
		c.groupMembership[a] = true
	}
}

// DisableAuthzAttribute toggles an authorization attribute to a disabled state on the credential.
func (c *Credentials) DisableAuthzAttribute(a string) {
	if enabled, ok := c.groupMembership[a]; ok && enabled {
		c.groupMembership[a] = false
	}
}

// Authorized indicates if the credential has the specified authorizing attribute.
//
// ASVS v5.0.0-8.2.1, v5.0.0-16.5.3: Access needs an explicit permission. An attribute that is unknown or disabled is
// denied.
func (c *Credentials) Authorized(a string) bool {
	if enabled, ok := c.groupMembership[a]; ok && enabled {
		return true
	}

	return false
}

// SessionID returns the credential's session ID.
func (c *Credentials) SessionID() string {
	return c.sessionID
}

// Expired indicates if the credential has expired.
//
// ASVS v5.0.0-7.3.2: A session has an absolute maximum lifetime, which is the end time of the ticket. The caller has to
// check this.
//
// MISS ASVS v5.0.0-7.3.2: Credentials without an expiry time never expire.
func (c *Credentials) Expired() bool {
	if !c.validUntil.IsZero() && time.Now().UTC().After(c.validUntil) {
		return true
	}

	return false
}

// ValidUntil returns the credential's valid until date.
func (c *Credentials) ValidUntil() time.Time {
	return c.validUntil
}

// Attributes returns the Credentials' attributes map.
func (c *Credentials) Attributes() map[string]any {
	return c.attributes
}

// SetAttribute sets the value of an attribute.
func (c *Credentials) SetAttribute(k string, v any) {
	c.attributes[k] = v
}

// SetAttributes replaces the attributes map with the one provided.
func (c *Credentials) SetAttributes(a map[string]any) {
	c.attributes = a
}

// RemoveAttribute deletes an attribute from the attribute map that has the key provided.
func (c *Credentials) RemoveAttribute(k string) {
	delete(c.attributes, k)
}

// Marshal the Credentials into a byte slice.
//
// Delegated credentials are left out. They hold the client's forwarded TGT and its session key, and the result is
// what a session manager stores, possibly in a cookie on the client.
//
// MISS ASVS v5.0.0-9.1.1: Self-contained tokens should have a signature or MAC. The result has neither, nor is it
// encrypted, so a session manager that gives it to the client has to add these.
func (c *Credentials) Marshal() ([]byte, error) {
	gob.Register(map[string]any{})
	gob.Register(ADCredentials{})

	buf := new(bytes.Buffer)
	enc := gob.NewEncoder(buf)
	mc := marshalCredentials{
		Username:        c.username,
		DisplayName:     c.displayName,
		Realm:           c.realm,
		CName:           c.cname,
		Keytab:          c.HasKeytab(),
		Password:        c.HasPassword(),
		Attributes:      marshalAttributes(c.attributes),
		ValidUntil:      c.validUntil,
		Authenticated:   c.authenticated,
		Human:           c.human,
		AuthTime:        c.authTime,
		GroupMembership: c.groupMembership,
		SessionID:       c.sessionID,
	}

	err := enc.Encode(&mc)
	if err != nil {
		return []byte{}, err
	}

	return buf.Bytes(), nil
}

// ASVS v5.0.0-14.2.6, v5.0.0-14.3.3: Delegated tickets and their keys are not stored in the session, which may be a
// cookie in a browser.
func marshalAttributes(a map[string]any) map[string]any {
	if _, ok := a[AttributeKeyDelegatedCredentials]; !ok {
		return a
	}

	m := make(map[string]any, len(a)-1)

	for k, v := range a {
		if k != AttributeKeyDelegatedCredentials {
			m[k] = v
		}
	}

	return m
}

// Unmarshal a byte slice into Credentials.
//
// ASVS v5.0.0-1.5.2: Data is only decoded to this type and the types registered here.
//
// MISS ASVS v5.0.0-1.5.2: Untrusted data should not reach an unsafe deserializer. The documentation of encoding/gob
// says it isn't hardened against adversarial input, so the session manager has to authenticate the data first.
func (c *Credentials) Unmarshal(b []byte) error {
	gob.Register(map[string]any{})
	gob.Register(ADCredentials{})

	mc := new(marshalCredentials)
	buf := bytes.NewBuffer(b)
	dec := gob.NewDecoder(buf)

	err := dec.Decode(mc)
	if err != nil {
		return err
	}

	c.username = mc.Username
	c.displayName = mc.DisplayName
	c.realm = mc.Realm
	c.cname = mc.CName
	c.attributes = mc.Attributes
	c.validUntil = mc.ValidUntil
	c.authenticated = mc.Authenticated
	c.human = mc.Human
	c.authTime = mc.AuthTime
	c.groupMembership = mc.GroupMembership
	c.sessionID = mc.SessionID

	return nil
}

// JSON return details of the Credentials in a JSON format.
//
// MISS ASVS v5.0.0-16.2.5: A session identifier should only be logged hashed or masked. It is output in full here.
func (c *Credentials) JSON() (string, error) {
	mc := marshalCredentials{
		Username:      c.username,
		DisplayName:   c.displayName,
		Realm:         c.realm,
		CName:         c.cname,
		Keytab:        c.HasKeytab(),
		Password:      c.HasPassword(),
		ValidUntil:    c.validUntil,
		Authenticated: c.authenticated,
		Human:         c.human,
		AuthTime:      c.authTime,
		SessionID:     c.sessionID,
	}

	b, err := json.MarshalIndent(mc, "", "  ")
	if err != nil {
		return "", err
	}

	return string(b), nil
}
