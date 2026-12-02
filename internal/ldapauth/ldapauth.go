// Package ldapauth checks passwords against an LDAP directory, in modes full
// and single (.specs/veho-deployment-modes.md §6): a search as the service
// account, a bind as the person, then the person's groups.
package ldapauth

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dihedron/veho/internal/config"
	"github.com/dihedron/veho/internal/passauth"
	"github.com/go-ldap/ldap/v3"
)

var (
	// ErrRefused is a sign-in the directory refuses: no such entry, several,
	// a wrong password, an empty one or a username out of form, alike to the
	// person (DM-4); the wrapping error says which, for the log and audit.
	ErrRefused = errors.New("ldapauth: refused")
	// ErrGone is an entry that no longer matches the user filter.
	ErrGone = errors.New("ldapauth: the entry is gone")
)

// maxGroups bounds the groups read for one person.
const maxGroups = 1000

// Entry is a person found in the directory.
type Entry struct {
	DN       string
	ID       string // IDAttribute's value: the identity's subject
	Username string
	Groups   []string
}

// Directory is one configured directory.
type Directory struct {
	conf     config.LDAP
	password string
	tls      *tls.Config
}

// New reads the service account's password, which must be private to its
// owner (DM-12), and the CA.
func New(conf config.LDAP) (*Directory, error) {
	fi, err := os.Stat(conf.BindPasswordFile)
	if err != nil {
		return nil, fmt.Errorf("ldap %s: %w", conf.Name, err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("ldap %s: %s must be a regular file of mode 0600 or tighter", conf.Name, conf.BindPasswordFile)
	}
	pw, err := os.ReadFile(conf.BindPasswordFile)
	if err != nil {
		return nil, fmt.Errorf("ldap %s: %w", conf.Name, err)
	}
	password := strings.TrimRight(string(pw), "\r\n")
	if password == "" {
		return nil, fmt.Errorf("ldap %s: %s is empty", conf.Name, conf.BindPasswordFile)
	}
	host, err := hostOf(conf.URL)
	if err != nil {
		return nil, fmt.Errorf("ldap %s: %w", conf.Name, err)
	}
	t := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if conf.CAFile != "" {
		pem, err := os.ReadFile(conf.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ldap %s: %w", conf.Name, err)
		}
		t.RootCAs = x509.NewCertPool()
		if !t.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ldap %s: no certificate in %s", conf.Name, conf.CAFile)
		}
	}
	return &Directory{conf: conf, password: password, tls: t}, nil
}

func hostOf(rawURL string) (string, error) {
	_, rest, ok := strings.Cut(rawURL, "://")
	if !ok {
		return "", fmt.Errorf("the URL %q has no scheme", rawURL)
	}
	host := strings.TrimSuffix(rest, "/")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(host, "[]"), nil
}

// Name is the directory's name, the issuer of its identities.
func (d *Directory) Name() string { return d.conf.Name }

// connect opens a TLS connection, bound as the service account.
func (d *Directory) connect() (*ldap.Conn, error) {
	c, err := ldap.DialURL(d.conf.URL, ldap.DialWithTLSConfig(d.tls), ldap.DialWithDialer(&net.Dialer{Timeout: d.conf.Timeout}))
	if err != nil {
		return nil, fmt.Errorf("ldap %s: %w", d.conf.Name, err)
	}
	c.SetTimeout(d.conf.Timeout)
	if d.conf.StartTLS {
		if err := c.StartTLS(d.tls); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("ldap %s: StartTLS: %w", d.conf.Name, err)
		}
	}
	if err := c.Bind(d.conf.BindDN, d.password); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("ldap %s: the service account's bind: %w", d.conf.Name, err)
	}
	return c, nil
}

// Authenticate checks username's password: ErrRefused for every refusal,
// another error when the directory cannot answer.
func (d *Directory) Authenticate(username, password string) (Entry, error) {
	// an empty password is an unauthenticated bind, which succeeds (DM-10)
	if passauth.CheckUsername(username) != nil {
		return Entry{}, fmt.Errorf("%w: a username out of form", ErrRefused)
	}
	if password == "" {
		return Entry{}, fmt.Errorf("%w: an empty password", ErrRefused)
	}
	c, err := d.connect()
	if err != nil {
		return Entry{}, err
	}
	defer func() { _ = c.Close() }()
	e, err := d.find(c, username)
	if errors.Is(err, ErrGone) {
		// the same work as for a person who exists: a bind that fails (DM-4)
		_ = c.Bind("cn=veho-no-such-entry,"+d.conf.UserBase, password)
		return Entry{}, fmt.Errorf("%w: no single entry matches", ErrRefused)
	}
	if err != nil {
		return Entry{}, err
	}
	if err := c.Bind(e.DN, password); err != nil {
		if refused(err) {
			return Entry{}, fmt.Errorf("%w: the bind as the person: %s", ErrRefused, ldap.LDAPResultCodeMap[resultCode(err)])
		}
		return Entry{}, fmt.Errorf("ldap %s: the bind: %w", d.conf.Name, err)
	}
	if err := c.Bind(d.conf.BindDN, d.password); err != nil {
		return Entry{}, fmt.Errorf("ldap %s: the service account's bind: %w", d.conf.Name, err)
	}
	if e.Groups, err = d.groups(c, e); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// Lookup finds username's entry and groups again, without a password (the
// re-check of a token): ErrGone when no single entry matches.
func (d *Directory) Lookup(username string) (Entry, error) {
	if passauth.CheckUsername(username) != nil {
		return Entry{}, ErrGone
	}
	c, err := d.connect()
	if err != nil {
		return Entry{}, err
	}
	defer func() { _ = c.Close() }()
	e, err := d.find(c, username)
	if err != nil {
		return Entry{}, err
	}
	if e.Groups, err = d.groups(c, e); err != nil {
		return Entry{}, err
	}
	return e, nil
}

func resultCode(err error) uint16 {
	var e *ldap.Error
	if errors.As(err, &e) {
		return e.ResultCode
	}
	return 0
}

// refused is a bind the directory refused for the person's sake, not its own.
func refused(err error) bool {
	return ldap.IsErrorAnyOf(err, ldap.LDAPResultInvalidCredentials, ldap.LDAPResultInappropriateAuthentication,
		ldap.LDAPResultUnwillingToPerform, ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultConstraintViolation)
}

// find is the one entry of username: ErrGone for none or several (DM-8).
func (d *Directory) find(c *ldap.Conn, username string) (Entry, error) {
	filter := strings.ReplaceAll(d.conf.UserFilter, "{username}", ldap.EscapeFilter(username))
	res, err := c.Search(ldap.NewSearchRequest(d.conf.UserBase, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, int(d.conf.Timeout.Seconds()), false, filter, []string{d.conf.IDAttribute}, nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) || (err == nil && len(res.Entries) != 1) {
		return Entry{}, ErrGone
	}
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return Entry{}, ErrGone
	}
	if err != nil {
		return Entry{}, fmt.Errorf("ldap %s: the search of a person: %w", d.conf.Name, err)
	}
	e := res.Entries[0]
	id := text(e.GetRawAttributeValue(d.conf.IDAttribute))
	if id == "" {
		return Entry{}, fmt.Errorf("ldap %s: an entry without %s", d.conf.Name, d.conf.IDAttribute)
	}
	return Entry{DN: e.DN, ID: id, Username: username}, nil
}

// text is an attribute's value as text: hex when it is binary (Active
// Directory's objectGUID).
func text(b []byte) string {
	if utf8.Valid(b) && !slices.Contains(b, 0) {
		return string(b)
	}
	return hex.EncodeToString(b)
}

// groups are e's groups' names, sorted; none without a group base.
func (d *Directory) groups(c *ldap.Conn, e Entry) ([]string, error) {
	if d.conf.GroupBase == "" {
		return nil, nil
	}
	filter := strings.NewReplacer("{dn}", ldap.EscapeFilter(e.DN), "{username}", ldap.EscapeFilter(e.Username)).Replace(d.conf.GroupFilter)
	res, err := c.Search(ldap.NewSearchRequest(d.conf.GroupBase, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		maxGroups, int(d.conf.Timeout.Seconds()), false, filter, []string{d.conf.GroupAttribute}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, fmt.Errorf("ldap %s: the search of groups: %w", d.conf.Name, err)
	}
	var out []string
	if res != nil {
		for _, g := range res.Entries {
			for _, v := range g.GetAttributeValues(d.conf.GroupAttribute) {
				if v != "" {
					out = append(out, v)
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
