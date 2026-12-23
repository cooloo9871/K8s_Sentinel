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

// Directory is what the handlers ask of Active Directory.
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

const directoryNoAccess = "this Active Directory account has not been given access to K8s Sentinel"

// directorySignIn signs a name and password in through Active Directory. A
// role given to the account by name on the Users page decides what it may do;
// without one, the first group mapping it matches does; with neither it is
// refused. On a refusal it returns the status and what to tell the browser;
// why AD refused goes to the log only.
func directorySignIn(users *auth.UserStore, directory Directory, username, password string, detail *auditRec) (auth.User, int, string) {
	du, err := directory.Authenticate(username, password)
	switch {
	case errors.Is(err, auth.ErrDirectoryUnavailable):
		log.Printf("auth: Active Directory sign-in of %q failed: %v", username, err)
		return auth.User{}, http.StatusServiceUnavailable, auth.ErrDirectoryUnavailable.Error()
	case err != nil:
		log.Printf("auth: Active Directory sign-in of %q refused: %v", username, err)
		return auth.User{}, http.StatusUnauthorized, "invalid credentials"
	}
	// A sign-in can change the account, so it takes the account's turn, from
	// here until its entry is written: see changing.
	detail.ctx = context.Background()
	if !detail.take(kindUser, true) || !detail.take(thingKey(kindUser, "/"+du.Username), false) {
		return auth.User{}, http.StatusServiceUnavailable, stillChanging
	}
	// What was typed was not a local account's name, but the account it
	// resolved to may be: EXAMPLE\admin is admin.
	u, exists := users.Get(du.Username)
	if exists && u.Source != auth.SourceDirectory {
		log.Printf("auth: Active Directory sign-in of %q refused: %q is a local account", username, du.Username)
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
		log.Printf("auth: Active Directory sign-in of %q refused: no role given by name and in no mapped group", username)
		return auth.User{}, http.StatusForbidden, directoryNoAccess
	}
	users.PutDirectoryUser(du.Username, du.Role, du.Namespaces)
	u, _ = users.Get(du.Username)
	detail.now(u)
	return u, http.StatusOK, ""
}

// addDirectoryUser gives an AD account a role by name. The account is looked
// up in the directory first, so a name that is nobody's is not added, and it
// is stored under the name AD has for it.
func addDirectoryUser(w http.ResponseWriter, r *http.Request, users *auth.UserStore, roles *auth.RoleStore, settings *auth.DirectoryStore, directory Directory, username string, role auth.Role, namespaces []string) {
	c := settings.Get()
	if !c.Enabled {
		http.Error(w, "Active Directory is not set up; do that under Settings, Active Directory first", http.StatusBadRequest)
		return
	}
	du, found, err := directory.Lookup(c, username)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if !found {
		http.Error(w, fmt.Sprintf("Active Directory has no account named %q", username), http.StatusNotFound)
		return
	}
	auditOf(r).target("", du.Username)
	if !onRole(roles, role, func() { err = users.AddDirectoryUser(du.Username, role, namespaces) }) {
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
// Active Directory's, and reports whether it did.
func refuseDirectoryAccount(w http.ResponseWriter, users *auth.UserStore, username string) bool {
	if u, ok := users.Get(username); !ok || u.Source != auth.SourceDirectory {
		return false
	}
	http.Error(w, "this account signs in through Active Directory; its password is changed there", http.StatusConflict)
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
			if u.Source == auth.SourceDirectory {
				fromDirectory = append(fromDirectory, u.Username)
			}
		}
		users.EndDirectorySessions()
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
		if err := c.Validate(); err != nil {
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
