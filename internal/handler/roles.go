package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"

	"github.com/cooloo9871/K8s_Sentinel/internal/auth"
)

type roleResp struct {
	Name        auth.Role        `json:"name"`
	Permissions auth.Permissions `json:"permissions"`
	BuiltIn     bool             `json:"builtIn"`
	// How many accounts have the role. One that has any cannot be deleted.
	Users int `json:"users"`
}

func listRolesHandler(roles *auth.RoleStore, users *auth.UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		count := map[auth.Role]int{}
		for _, u := range users.List() {
			count[u.Role]++
		}
		all := roles.List()
		resp := make([]roleResp, 0, len(all))
		for _, d := range all {
			resp = append(resp, roleResp{Name: d.Name, Permissions: d.Permissions, BuiltIn: d.BuiltIn, Users: count[d.Name]})
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

// roleError answers a role store's refusal with the status it deserves.
func roleError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, auth.ErrRoleName), errors.Is(err, auth.ErrRolePermissions):
		status = http.StatusBadRequest
	case errors.Is(err, auth.ErrRoleExists), errors.Is(err, auth.ErrRoleBuiltIn):
		status = http.StatusConflict
	case errors.Is(err, auth.ErrRoleNotFound):
		status = http.StatusNotFound
	}
	msg := err.Error()
	writeError(w, status, string(msg[0]-32)+msg[1:]+".")
}

// auditRole is auditUser for a role.
func auditRole(r *http.Request, roles *auth.RoleStore, name auth.Role, side func(*auditRec, any)) {
	a := auditOf(r)
	a.target("", string(name))
	if def, ok := roles.Get(name); ok {
		side(a, def)
	}
}

func createRoleHandler(roles *auth.RoleStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name        auth.Role        `json:"name"`
			Permissions auth.Permissions `json:"permissions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		auditOf(r).target("", strings.TrimSpace(string(body.Name)))
		if err := roles.Create(auth.RoleDef{Name: body.Name, Permissions: body.Permissions}); err != nil {
			roleError(w, err)
			return
		}
		auditRole(r, roles, body.Name, (*auditRec).now)
		w.WriteHeader(http.StatusCreated)
	}
}

// updateRoleHandler changes what a role grants. Every account that has it gets
// the new levels on its next request; nobody is signed out. An event stream
// is a request that stays under way, so the streams of those accounts are
// ended, whatever the change was: the page opens its stream again, and gets
// what the role allows now.
func updateRoleHandler(roles *auth.RoleStore, users *auth.UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Permissions auth.Permissions `json:"permissions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad request")
			return
		}
		name := auth.Role(chi.URLParam(r, "name"))
		auditRole(r, roles, name, (*auditRec).was)
		if err := roles.Update(name, body.Permissions); err != nil {
			roleError(w, err)
			return
		}
		auditRole(r, roles, name, (*auditRec).now)
		for _, u := range users.List() {
			if u.Role == name {
				liveStreams.ended(u.Username, "")
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// roleUse is held while a role is deleted, while the group mappings are saved
// and while an account is given a role. Each looks at what the other writes,
// and between its look and its write the other must not get in: that would
// leave a group or an account on a role that is gone.
var roleUse sync.Mutex

// onRole runs give, which puts an account on the role, if the role is there,
// and keeps it there meanwhile. It reports whether it was.
func onRole(roles *auth.RoleStore, role auth.Role, give func()) bool {
	roleUse.Lock()
	defer roleUse.Unlock()
	if _, ok := roles.Get(role); !ok {
		return false
	}
	give()
	return true
}

func deleteRoleHandler(roles *auth.RoleStore, users *auth.UserStore, directories origins) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := auth.Role(chi.URLParam(r, "name"))
		// Said first: moving accounts and groups off it would not help.
		if d, ok := roles.Get(name); ok && d.BuiltIn {
			roleError(w, auth.ErrRoleBuiltIn)
			return
		}
		roleUse.Lock()
		defer roleUse.Unlock()
		// An account left on a role that is gone could do nothing at all.
		n := 0
		for _, u := range users.List() {
			if u.Role == name {
				n++
			}
		}
		if n > 0 {
			noun := "accounts have"
			if n == 1 {
				noun = "account has"
			}
			writeError(w, http.StatusConflict, fmt.Sprintf("%d %s this role. Give them another role first.", n, noun))
			return
		}
		// Nor would whoever signs in through a group that is mapped to it,
		// whether or not anyone has yet. A group may have several rows.
		for _, o := range directories {
			groups := map[string]bool{}
			for _, m := range o.settings.Get().Mappings {
				if m.Role == name {
					groups[strings.ToLower(m.Group)] = true
				}
			}
			if n := len(groups); n > 0 {
				msg := fmt.Sprintf("%d %s groups have this role. Give them another role first.", n, o.name)
				if n == 1 {
					msg = "1 " + o.name + " group has this role. Give it another role first."
				}
				writeError(w, http.StatusConflict, msg)
				return
			}
		}
		auditRole(r, roles, name, (*auditRec).was)
		if err := roles.Delete(name); err != nil {
			roleError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
