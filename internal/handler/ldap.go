package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

// ldapSettings is the directory configuration as the settings page sends and
// reads it. The bind password is only ever sent: reading says whether there is
// one, and sending none keeps the one there is.
type ldapSettings struct {
	auth.LDAPConfig
	BindPassword    *string `json:"bindPassword,omitempty"`
	HasBindPassword bool    `json:"hasBindPassword"`
}

func getLDAPHandler(dir *auth.Directory) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		c := dir.Config()
		out := ldapSettings{LDAPConfig: c, HasBindPassword: c.BindPassword != ""}
		out.LDAPConfig.BindPassword = ""
		if out.Mappings == nil {
			out.Mappings = []auth.LDAPMapping{}
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// withPassword turns what the page sent into a configuration to use. A
// password that was not sent is the one kept, but only for the same account on
// the same server: otherwise changing the URL would send the kept password to
// wherever the new one points.
func withPassword(in ldapSettings, kept auth.LDAPConfig) auth.LDAPConfig {
	c := in.LDAPConfig
	c.URL, c.BindDN = strings.TrimSpace(c.URL), strings.TrimSpace(c.BindDN)
	c.UserBaseDN, c.GroupBaseDN = strings.TrimSpace(c.UserBaseDN), strings.TrimSpace(c.GroupBaseDN)
	c.UserFilter, c.GroupFilter = strings.TrimSpace(c.UserFilter), strings.TrimSpace(c.GroupFilter)
	switch {
	case c.BindDN == "":
		c.BindPassword = ""
	case in.BindPassword != nil:
		c.BindPassword = *in.BindPassword
	case c.URL == kept.URL && c.BindDN == kept.BindDN:
		c.BindPassword = kept.BindPassword
	default:
		c.BindPassword = ""
	}
	return c
}

// cleaned is the configuration the page sent, ready to use: its password
// settled and its namespaces in order.
func cleaned(in ldapSettings, kept auth.LDAPConfig) (auth.LDAPConfig, error) {
	c := withPassword(in, kept)
	for i := range c.Mappings {
		c.Mappings[i].Group = strings.TrimSpace(c.Mappings[i].Group)
		ns, err := cleanNamespaces(c.Mappings[i].Namespaces)
		if err != nil {
			return auth.LDAPConfig{}, auth.LDAPInvalid(err.Error())
		}
		c.Mappings[i].Namespaces = ns
	}
	return c, nil
}

func setLDAPHandler(dir *auth.Directory, roles *auth.RoleStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		kept := dir.Config()
		var in ldapSettings
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		c, err := cleaned(in, kept)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		for _, m := range c.Mappings {
			if _, ok := roles.Get(m.Role); m.Role != "" && !ok {
				writeError(w, http.StatusBadRequest, "there is no role "+string(m.Role))
				return
			}
		}
		// The account was changed and its password not given again: say so
		// rather than save a configuration that cannot bind.
		if c.Enabled && c.BindDN != "" && c.BindPassword == "" {
			writeError(w, http.StatusBadRequest, "the bind password is required for this server and bind DN")
			return
		}
		if err := dir.SetConfig(c); err != nil {
			var invalid auth.LDAPInvalid
			if errors.As(err, &invalid) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// testLDAPHandler tries a configuration that has not been saved: it connects
// and binds, and with a name looks that person up, so that what the directory
// answers is seen before anyone depends on it.
func testLDAPHandler(dir *auth.Directory) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		var in struct {
			ldapSettings
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		c, err := cleaned(in.ldapSettings, dir.Config())
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		id, err := c.Check(in.Username, in.Password)
		out := map[string]any{"ok": err == nil}
		if err != nil {
			out["error"] = err.Error()
		}
		// A person who was found is shown even when their password was wrong.
		if id.DN != "" {
			out["user"] = id
		}
		writeJSON(w, http.StatusOK, out)
	}
}
