package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// Directory is what the handlers ask of a directory: Active Directory, or an
// LDAP one.
type Directory interface {
	// Enabled reports whether accounts from the directory may sign in.
	Enabled() bool
	// Find is the account a name is in the directory, as it is set up, and
	// what its groups give it.
	Find(ctx context.Context, username string) (auth.DirectoryUser, bool, error)
	// Check checks the password of an account Find returned. Its error is
	// auth.ErrDirectoryCredentials, or one that auth.Unavailable knows.
	Check(ctx context.Context, u auth.DirectoryUser, password string) error
	// Lookup tries the given settings, and with a username reports what that
	// account would get.
	Lookup(ctx context.Context, c auth.DirectoryConfig, username string) (auth.DirectoryUser, bool, error)
	// Settle makes of settings the ones that are saved, or refuses them: see
	// auth.Directory.Settle.
	Settle(ctx context.Context, c auth.DirectoryConfig) (auth.DirectoryConfig, error)
	// Certificate is the certificate the server at a URL presents, and what
	// trusting it would put in the settings: see auth.Directory.Certificate.
	Certificate(ctx context.Context, url string) (auth.ServerCertificate, error)
}

// origin is one directory accounts can come from.
type origin struct {
	source   string // what auth.User.Source is for its accounts
	name     string // what it is called on the screen and in the log
	dir      Directory
	settings *auth.DirectoryStore
}

// origins is the directories there are, switched on or not.
type origins []origin

func (ds origins) of(source string) *origin {
	for i := range ds {
		if ds[i].source == source {
			return &ds[i]
		}
	}
	return nil
}

func (o *origin) noAccess() string {
	return "this " + o.name + " account has not been given access to K8s Sentinel"
}

func (o *origin) unreachable() string { return o.name + " could not be reached" }

// misfit is what a sign-in is told when the directory answered and its
// settings do not fit it: nobody's password is wrong, and nothing is down.
func (o *origin) misfit() string {
	return o.name + " sign-in is set up wrongly: its group base DN was not found in the directory"
}

// What a sign-in is told that was decided under settings saved over since.
const settingsChanged = "The directory's settings were changed during the sign-in. Try again."

const nameInTwoDirectories = "the name is an account in more than one directory; give the one that is meant a role by name on the Users page"

// choose says which directory a name that is no local account's is checked
// against. A name is one account's, and an account is from one directory:
//
//   - A name Sentinel has an account for is checked against that account's
//     directory and no other, whatever the others answer and whether or not
//     they can be reached. So is another form of that name (EXAMPLE\alice,
//     alice@example.com) once the account's own directory has said whose it
//     is.
//   - A name it has no account for is let through only when every directory
//     that could have it has answered and exactly one of them has it. One
//     that cannot be reached could have it, so the sign-in is refused; two
//     that have it are two people, and neither is let in until an
//     administrator gives one of them a role by name.
//   - EXAMPLE\name is Active Directory's way of writing a name and no LDAP
//     account's (auth.findLDAP has none with a backslash), so LDAP is not
//     asked for it, and need not be reachable. It is still asked, when it
//     answers, whether the name Active Directory gave is somebody's there
//     too. A name with an @ is not so: an LDAP account can be named by an
//     address.
//
// A directory whose settings do not fit it comes back with status 503 and
// what is wrong in why.
//
// No password is sent anywhere before that is settled. The account comes
// back as the directory had it when it was asked, so it is not asked again.
// A nil origin with status 401 is nobody's name; why is for the log, not the
// browser.
func (ds origins) choose(ctx context.Context, users *auth.UserStore, typed string) (o *origin, account *auth.DirectoryUser, status int, why string) {
	var on []*origin
	for i := range ds {
		if ds[i].dir.Enabled() {
			on = append(on, &ds[i])
		}
	}
	if len(on) == 0 {
		return nil, nil, http.StatusUnauthorized, ""
	}
	// Accounts are kept in lower case, and people type as they like.
	for _, name := range []string{typed, strings.ToLower(strings.TrimSpace(typed))} {
		if u, ok := users.Get(name); ok && u.Source != "" {
			if o := ds.of(u.Source); o != nil && o.dir.Enabled() {
				return o, nil, http.StatusOK, ""
			}
			return nil, nil, http.StatusUnauthorized, "its directory is switched off"
		}
	}
	// With one directory there is no other to mistake the name for.
	if len(on) == 1 {
		return on[0], nil, http.StatusOK, ""
	}
	type hit struct {
		o       *origin
		name    string
		account *auth.DirectoryUser
	}
	var found []hit
	var down *origin
	// look asks one directory. It reports whether that settles it: the name
	// is the account Sentinel has from that directory.
	look := func(o *origin, name string, first bool) (settled bool, err error) {
		du, ok, err := o.dir.Find(ctx, name)
		if err != nil {
			log.Printf("auth: %s sign-in of %q failed: %s", o.name, typed, told(err))
			return false, err
		}
		if !ok {
			return false, nil
		}
		h := hit{o: o, name: du.Username}
		// What was found by the name as it was typed is who signs in. What
		// was found by the name another directory gave is not: the person
		// typed a name that directory does not answer to.
		if first {
			h.account = &du
		}
		found = append(found, h)
		u, has := users.Get(du.Username)
		return has && u.Source == o.source, nil
	}
	adOnly := strings.Contains(typed, `\`)
	for _, o := range on {
		if adOnly && o.source != auth.SourceDirectory {
			continue
		}
		settled, err := look(o, typed, true)
		switch {
		case auth.Unavailable(err):
			if down == nil {
				down = o
			}
		case errors.Is(err, auth.ErrDirectorySettings):
			return o, nil, http.StatusServiceUnavailable, o.misfit()
		case err != nil:
			// It is there and cannot be let in: why is in the log.
			return nil, nil, http.StatusUnauthorized, ""
		case settled:
			h := found[len(found)-1]
			return h.o, h.account, http.StatusOK, ""
		}
	}
	if down != nil {
		return down, nil, http.StatusServiceUnavailable, ""
	}
	// What was typed can be another form of a name: EXAMPLE\alice is alice,
	// and alice may be somebody in the other directory.
	if len(found) == 1 && !strings.EqualFold(found[0].name, strings.TrimSpace(typed)) {
		first := found[0]
		for _, o := range on {
			if o == first.o {
				continue
			}
			settled, err := look(o, first.name, false)
			switch {
			case auth.Unavailable(err) && adOnly:
				// What was typed is not its to answer for.
			case auth.Unavailable(err):
				return o, nil, http.StatusServiceUnavailable, ""
			case errors.Is(err, auth.ErrDirectorySettings):
				return o, nil, http.StatusServiceUnavailable, o.misfit()
			case err != nil:
				return nil, nil, http.StatusUnauthorized, ""
			case settled:
				h := found[len(found)-1]
				return h.o, h.account, http.StatusOK, ""
			}
		}
	}
	switch len(found) {
	case 0:
		return nil, nil, http.StatusUnauthorized, ""
	case 1:
		return found[0].o, found[0].account, http.StatusOK, ""
	}
	return nil, nil, http.StatusUnauthorized, nameInTwoDirectories
}

// directorySignIn signs a name and password in through a directory. A role
// given to the account by name on the Users page decides what it may do;
// without one, the first group mapping it matches does; with neither it is
// refused. On a refusal it returns the status and what to tell the browser;
// why the directory refused goes to the log only.
//
// account is the account when choose has asked the directory already. epoch
// is the directory's auth.UserStore.DirectoryEpoch as it was before any settings were read:
// what is decided here under settings that have been saved over since is not
// written, and makes no session.
func directorySignIn(ctx context.Context, users *auth.UserStore, o *origin, account *auth.DirectoryUser, epoch uint64, username, password string, detail *auditRec) (auth.User, int, string) {
	var du auth.DirectoryUser
	var err error
	if account != nil {
		du = *account
	} else {
		var found bool
		du, found, err = o.dir.Find(ctx, username)
		if err == nil && !found {
			err = fmt.Errorf("%w: no such account", auth.ErrDirectoryCredentials)
		}
	}
	if err == nil {
		err = o.dir.Check(ctx, du, password)
	}
	switch {
	case auth.Unavailable(err):
		log.Printf("auth: %s sign-in of %q failed: %s", o.name, username, told(err))
		return auth.User{}, http.StatusServiceUnavailable, o.unreachable()
	case errors.Is(err, auth.ErrDirectorySettings):
		log.Printf("auth: %s sign-in of %q failed: %s", o.name, username, told(err))
		return auth.User{}, http.StatusServiceUnavailable, o.misfit()
	case err != nil:
		log.Printf("auth: %s sign-in of %q refused: %s", o.name, username, told(err))
		return auth.User{}, http.StatusUnauthorized, "invalid credentials"
	}
	// A sign-in can change the account, so it takes the account's turn, from
	// here until its entry is written: see changing.
	detail.ctx = context.Background()
	if !detail.take(kindUser, true) || !detail.take(thingKey(kindUser, "/"+du.Username), false) {
		return auth.User{}, http.StatusServiceUnavailable, stillChanging
	}
	// What was typed was not a local account's name, but the account it
	// resolved to may be: EXAMPLE\admin is admin. Nor is it another
	// directory's account of that name.
	u, exists := users.Get(du.Username)
	if exists && u.Source != o.source {
		log.Printf("auth: %s sign-in of %q refused: %q is an account from elsewhere (%s)", o.name, username, auth.Printable(du.Username, 200), sourceName(u.Source))
		return auth.User{}, http.StatusUnauthorized, "invalid credentials"
	}
	if exists && u.Assigned {
		if users.DirectoryEpoch(o.source) != epoch {
			return auth.User{}, http.StatusServiceUnavailable, settingsChanged
		}
		return u, http.StatusOK, ""
	}
	// From here the sign-in changes the account: what its groups give it now
	// replaces what they gave it before, or takes it away.
	if exists {
		detail.was(u)
	}
	if !du.Mapped {
		// It came in by a group before and is in none now.
		if exists {
			users.Delete(du.Username)
		}
		log.Printf("auth: %s sign-in of %q refused: no role given by name and in no mapped group", o.name, username)
		return auth.User{}, http.StatusForbidden, o.noAccess()
	}
	if !users.PutDirectoryUser(o.source, epoch, du.Username, du.Role, du.Namespaces) {
		return auth.User{}, http.StatusServiceUnavailable, settingsChanged
	}
	if u, exists = users.Get(du.Username); !exists {
		return auth.User{}, http.StatusServiceUnavailable, settingsChanged
	}
	detail.now(u)
	return u, http.StatusOK, ""
}

// sourceName is what an account's source is called.
func sourceName(source string) string {
	switch source {
	case auth.SourceDirectory:
		return "Active Directory"
	case auth.SourceLDAP:
		return "LDAP"
	}
	return "local"
}

// told is why a directory could not be asked or refused, for the log and for
// whoever asked. What a server answered, and what its certificate says, is in
// it as that server wrote it: see auth.Printable.
func told(err error) string { return auth.Printable(err.Error(), 2000) }

// addDirectoryUser gives a directory's account a role by name. The account is
// looked up in the directory first, so a name that is nobody's is not added,
// and it is stored under the name the directory has for it.
func addDirectoryUser(w http.ResponseWriter, r *http.Request, users *auth.UserStore, roles *auth.RoleStore, o *origin, username string, role auth.Role, namespaces []string) {
	c := o.settings.Get()
	if !c.Enabled {
		http.Error(w, fmt.Sprintf("%s is not set up; do that under Settings, Active Directory / LDAP first", o.name), http.StatusBadRequest)
		return
	}
	du, found, err := o.dir.Lookup(r.Context(), c, username)
	if err != nil {
		http.Error(w, told(err), http.StatusBadGateway)
		return
	}
	if !found {
		http.Error(w, fmt.Sprintf("%s has no account named %q", o.name, username), http.StatusNotFound)
		return
	}
	auditOf(r).target("", du.Username)
	if !onRole(roles, role, func() { err = users.AddDirectoryUser(o.source, du.Username, role, namespaces) }) {
		http.Error(w, fmt.Sprintf("there is no role named %q", role), http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	auditUser(r, users, du.Username, (*auditRec).now)
	w.WriteHeader(http.StatusCreated)
}

// refuseDirectoryAccount writes the refusal for an account whose password is
// a directory's, and reports whether it did.
func refuseDirectoryAccount(w http.ResponseWriter, users *auth.UserStore, username string) bool {
	u, ok := users.Get(username)
	if !ok || u.Source == "" {
		return false
	}
	http.Error(w, "this account signs in through "+sourceName(u.Source)+"; its password is changed there", http.StatusConflict)
	return true
}

// directoryMapping is a mapping as it is read and sent. In the settings an
// empty list of namespaces is the whole cluster; sent, it has to say so, or
// a namespace that was meant and not ticked would give the group everything.
type directoryMapping struct {
	auth.DirectoryMapping
	WholeCluster bool `json:"wholeCluster"`
}

// directorySettings is the settings as they are read and sent.
type directorySettings struct {
	auth.DirectoryConfig
	Mappings []directoryMapping `json:"mappings"`
}

// config is the settings that were sent, or why their mappings are refused.
func (s directorySettings) config() (auth.DirectoryConfig, error) {
	c := s.DirectoryConfig
	c.Mappings = make([]auth.DirectoryMapping, len(s.Mappings))
	var err error
	for i, m := range s.Mappings {
		c.Mappings[i] = m.DirectoryMapping
		some := false
		for _, ns := range m.Namespaces {
			some = some || strings.TrimSpace(ns) != ""
		}
		switch {
		case err != nil:
		case some && m.WholeCluster:
			err = fmt.Errorf("the mapping %q is for the whole cluster and for namespaces: it is one or the other", strings.TrimSpace(m.Group))
		case !some && !m.WholeCluster:
			err = fmt.Errorf("the mapping %q has no namespace: tick at least one, or give it the whole cluster", strings.TrimSpace(m.Group))
		}
	}
	return c, err
}

type directorySettingsResp struct {
	directorySettings
	// The password itself is never sent back.
	BindPasswordSet bool `json:"bindPasswordSet"`
}

func getDirectorySettings(store *auth.DirectoryStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := store.Get()
		resp := directorySettingsResp{BindPasswordSet: c.BindPassword != ""}
		resp.DirectoryConfig = c
		resp.BindPassword = ""
		resp.Mappings = []directoryMapping{}
		for _, m := range c.Mappings {
			m.Namespaces = nonNil(m.Namespaces)
			resp.Mappings = append(resp.Mappings, directoryMapping{m, len(m.Namespaces) == 0})
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

// cleanDirectoryConfig trims what was typed and checks what only the handlers
// know: that each mapping's role exists and its namespaces are names.
func cleanDirectoryConfig(c auth.DirectoryConfig, roles *auth.RoleStore) (auth.DirectoryConfig, error) {
	c.URL = strings.TrimSpace(c.URL)
	c.TLSServerName = strings.TrimSpace(c.TLSServerName)
	c.CACert = strings.TrimSpace(c.CACert)
	c.BindDN = strings.TrimSpace(c.BindDN)
	c.BaseDN = strings.TrimSpace(c.BaseDN)
	c.UserAttribute = strings.TrimSpace(c.UserAttribute)
	c.UserFilter = strings.TrimSpace(c.UserFilter)
	c.GroupBaseDN = strings.TrimSpace(c.GroupBaseDN)
	for i, m := range c.Mappings {
		m.Group = strings.TrimSpace(m.Group)
		if _, ok := roles.Get(m.Role); !ok {
			return c, fmt.Errorf("there is no role named %q", m.Role)
		}
		namespaces, err := cleanNamespaces(m.Namespaces)
		if err != nil {
			return c, err
		}
		m.Namespaces = namespaces
		c.Mappings[i] = m
	}
	return c, nil
}

func setDirectorySettings(store *auth.DirectoryStore, directory Directory, roles *auth.RoleStore, users *auth.UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var sent directorySettings
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		body, err := sent.config()
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		// What is saved is what the directory makes of what was typed, and it
		// is asked before anything is held: see auth.Directory.Settle.
		if body.Enabled {
			c, err := cleanDirectoryConfig(body, roles)
			if err == nil && c.BindDN != "" {
				c, err = store.WithSavedPassword(c)
			}
			if err == nil {
				err = store.Validate(store.Complete(c))
			}
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			settled, err := directory.Settle(r.Context(), store.Complete(c))
			if err != nil {
				status := http.StatusBadRequest
				if auth.Unavailable(err) {
					status = http.StatusBadGateway
				}
				writeError(w, status, told(err))
				return
			}
			body.Mappings = settled.Mappings
		}
		// From the check that each mapping's role exists to the save, no role
		// is deleted.
		auditOf(r).turn()
		roleUse.Lock()
		auditOf(r).was(store.Get())
		c, err := cleanDirectoryConfig(body, roles)
		if err == nil {
			err = store.Save(c)
		}
		roleUse.Unlock()
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		auditOf(r).now(store.Get())
		// What the accounts from the directory may do was decided under the
		// old settings, so they sign in again.
		var fromDirectory []string
		for _, u := range users.List() {
			if u.Source == store.Source() {
				fromDirectory = append(fromDirectory, u.Username)
			}
		}
		users.EndDirectorySessions(store.Source())
		for _, name := range fromDirectory {
			inFlight.ended(name, "")
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// testDirectorySettings tries the settings as they are on the form, saved or
// not, and with a username says what that account would get.
func testDirectorySettings(store *auth.DirectoryStore, directory Directory) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Config   directorySettings `json:"config"`
			Username string            `json:"username"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		c, err := body.Config.config()
		// What was tried: the settings on the form and the account looked up.
		tried := audit.Tree(c).(map[string]any)
		tried["username"] = body.Username
		auditOf(r).now(tried)
		if err == nil {
			c, err = store.WithSavedPassword(c)
		}
		if err == nil {
			c.Enabled = true
			err = store.Validate(c)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		auditOf(r).reachesOut()
		// Whoever asked and went away takes the test with them: see
		// auth.Directory.Lookup. What is tried is what a save would keep.
		c, err = directory.Settle(r.Context(), c)
		var u auth.DirectoryUser
		var found bool
		if err == nil {
			u, found, err = directory.Lookup(r.Context(), c, body.Username)
		}
		if err != nil {
			// It is the administrator asking, so the reason is the answer.
			writeError(w, http.StatusBadGateway, told(err))
			return
		}
		u.Groups = append([]auth.DirectoryGroup{}, u.Groups...)
		u.Namespaces = nonNil(u.Namespaces)
		writeJSON(w, http.StatusOK, map[string]any{"found": found, "account": u})
	}
}

// directoryCertificate shows the certificate the server at a URL presents, for
// the form to take as the one to trust. It saves nothing, and sends the
// server nothing but a TLS handshake: see auth.Directory.Certificate. It
// connects where a test of the settings connects, for whoever may run one.
func directoryCertificate(directory Directory) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			URL string `json:"url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		url := strings.TrimSpace(body.URL)
		auditOf(r).now(map[string]any{"url": url})
		auditOf(r).reachesOut()
		cert, err := directory.Certificate(r.Context(), url)
		switch {
		case auth.Unavailable(err) || errors.Is(err, auth.ErrNoCertificate):
			writeError(w, http.StatusBadGateway, told(err))
		case err != nil:
			writeError(w, http.StatusBadRequest, told(err))
		default:
			cert.Names = nonNil(cert.Names)
			writeJSON(w, http.StatusOK, cert)
		}
	}
}
