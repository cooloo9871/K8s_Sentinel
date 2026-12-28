package handler

import (
	"context"
	"encoding/json"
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
	// Authenticate checks a name and a password. Its error is one of
	// auth.ErrDirectoryCredentials, ErrDirectoryNoAccess and ErrDirectoryUnavailable.
	Authenticate(username, password string) (auth.DirectoryUser, error)
	// Lookup tries the given settings, and with a username reports what that
	// account would get.
	Lookup(c auth.DirectoryConfig, username string) (auth.DirectoryUser, bool, error)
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

const nameInTwoDirectories = "the name is an account in more than one directory; give the one that is meant a role by name on the Users page"

// choose says which directory a name that is no local account's is checked
// against. A name is one account's, and an account is from one directory:
//
//   - A name Sentinel has an account for is checked against that account's
//     directory and no other, whatever the others answer and whether or not
//     they can be reached.
//   - A name it has no account for is let through only when every directory
//     that is switched on has answered and exactly one of them has it. One
//     that cannot be reached could have it, so the sign-in is refused; two
//     that have it are two people, and neither is let in until an
//     administrator gives one of them a role by name.
//
// No password is sent anywhere before that is settled. A nil origin with
// status 401 is nobody's name; why is for the log, not the browser.
func (ds origins) choose(users *auth.UserStore, typed string) (o *origin, status int, why string) {
	var on []*origin
	for i := range ds {
		if ds[i].dir.Enabled() {
			on = append(on, &ds[i])
		}
	}
	if len(on) == 0 {
		return nil, http.StatusUnauthorized, ""
	}
	if u, ok := users.Get(typed); ok && u.Source != "" {
		if o := ds.of(u.Source); o != nil && o.dir.Enabled() {
			return o, http.StatusOK, ""
		}
		return nil, http.StatusUnauthorized, "its directory is switched off"
	}
	// With one directory there is no other to mistake the name for.
	if len(on) == 1 {
		return on[0], http.StatusOK, ""
	}
	type hit struct {
		o    *origin
		name string
	}
	var found []hit
	look := func(o *origin, name string) (bool, error) {
		du, ok, err := o.dir.Lookup(o.settings.Get(), name)
		if err != nil {
			log.Printf("auth: %s sign-in of %q failed: %v", o.name, typed, err)
			return false, err
		}
		if ok {
			found = append(found, hit{o, du.Username})
		}
		return ok, nil
	}
	for _, o := range on {
		if _, err := look(o, typed); err != nil {
			return o, http.StatusServiceUnavailable, ""
		}
	}
	// What was typed can be another form of a name: EXAMPLE\alice is alice,
	// and alice may be somebody in the other directory.
	if len(found) == 1 && !strings.EqualFold(found[0].name, strings.TrimSpace(typed)) {
		first := found[0]
		for _, o := range on {
			if o == first.o {
				continue
			}
			if _, err := look(o, first.name); err != nil {
				return o, http.StatusServiceUnavailable, ""
			}
		}
	}
	// The one Sentinel already has an account for is the one that is meant.
	for _, h := range found {
		if u, ok := users.Get(h.name); ok && u.Source == h.o.source {
			return h.o, http.StatusOK, ""
		}
	}
	switch len(found) {
	case 0:
		return nil, http.StatusUnauthorized, ""
	case 1:
		return found[0].o, http.StatusOK, ""
	}
	return nil, http.StatusUnauthorized, nameInTwoDirectories
}

// directorySignIn signs a name and password in through a directory. A role
// given to the account by name on the Users page decides what it may do;
// without one, the first group mapping it matches does; with neither it is
// refused. On a refusal it returns the status and what to tell the browser;
// why the directory refused goes to the log only.
func directorySignIn(users *auth.UserStore, o *origin, username, password string, detail *auditRec) (auth.User, int, string) {
	du, err := o.dir.Authenticate(username, password)
	switch {
	case auth.Unavailable(err):
		log.Printf("auth: %s sign-in of %q failed: %v", o.name, username, err)
		return auth.User{}, http.StatusServiceUnavailable, o.unreachable()
	case err != nil:
		log.Printf("auth: %s sign-in of %q refused: %v", o.name, username, err)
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
		log.Printf("auth: %s sign-in of %q refused: %q is an account from elsewhere (%s)", o.name, username, du.Username, sourceName(u.Source))
		return auth.User{}, http.StatusUnauthorized, "invalid credentials"
	}
	if exists && u.Assigned {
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
	users.PutDirectoryUser(o.source, du.Username, du.Role, du.Namespaces)
	u, _ = users.Get(du.Username)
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

// addDirectoryUser gives a directory's account a role by name. The account is
// looked up in the directory first, so a name that is nobody's is not added,
// and it is stored under the name the directory has for it.
func addDirectoryUser(w http.ResponseWriter, r *http.Request, users *auth.UserStore, roles *auth.RoleStore, o *origin, username string, role auth.Role, namespaces []string) {
	c := o.settings.Get()
	if !c.Enabled {
		http.Error(w, fmt.Sprintf("%s is not set up; do that under Settings, %s first", o.name, o.name), http.StatusBadRequest)
		return
	}
	du, found, err := o.dir.Lookup(c, username)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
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

type directorySettingsResp struct {
	auth.DirectoryConfig
	// The password itself is never sent back.
	BindPasswordSet bool `json:"bindPasswordSet"`
}

func getDirectorySettings(store *auth.DirectoryStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := store.Get()
		resp := directorySettingsResp{DirectoryConfig: c, BindPasswordSet: c.BindPassword != ""}
		resp.BindPassword = ""
		if resp.Mappings == nil {
			resp.Mappings = []auth.DirectoryMapping{}
		}
		for i := range resp.Mappings {
			resp.Mappings[i].Namespaces = nonNil(resp.Mappings[i].Namespaces)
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

func setDirectorySettings(store *auth.DirectoryStore, roles *auth.RoleStore, users *auth.UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body auth.DirectoryConfig
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad request")
			return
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
			Config   auth.DirectoryConfig `json:"config"`
			Username string               `json:"username"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		// What was tried: the settings on the form and the account looked up.
		tried := audit.Tree(body.Config).(map[string]any)
		tried["username"] = body.Username
		auditOf(r).now(tried)
		c := store.WithSavedPassword(body.Config)
		c.Enabled = true
		if err := store.Validate(c); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		auditOf(r).reachesOut()
		u, found, err := directory.Lookup(c, body.Username)
		if err != nil {
			// It is the administrator asking, so the reason is the answer.
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		u.Groups = append([]auth.DirectoryGroup{}, u.Groups...)
		u.Namespaces = nonNil(u.Namespaces)
		writeJSON(w, http.StatusOK, map[string]any{"found": found, "account": u})
	}
}
