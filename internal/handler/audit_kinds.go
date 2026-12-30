package handler

import (
	"net/http"

	"github.com/cooloo9871/K8s_Sentinel/internal/audit"
)

// The kinds of thing an audit entry is about.
const (
	kindTracing    = "Tracing policy"
	kindNetwork    = "Network policy"
	kindAdmission  = "Admission policy"
	kindBinding    = "Admission binding"
	kindTemplate   = "Policy template"
	kindDiscovery  = "Behavior discovery"
	kindPod        = "Pod"
	kindRegistry   = "Registry"
	kindAlert      = "Alert rule"
	kindSyslog     = "Syslog config"
	kindUser       = "User"
	kindRole       = "Role"
	kindSession    = audit.KindSession
	kindSessionTTL = "Session timeout"
	kindRetention  = "Event retention"
	kindNetworks   = "Internal networks"
	kindDirectory  = "Active Directory"
	kindLDAP       = "LDAP"
)

// What an entry says was done.
const (
	verbCreate     = "Create"
	verbChange     = "Change"
	verbDelete     = "Delete"
	verbEnable     = "Enable"
	verbDisable    = "Disable"
	verbQuarantine = "Quarantine"
	verbRelease    = "Release"
	verbScan       = "Scan"
	verbTest       = audit.VerbTest
	verbClear      = "Clear"
	verbSignIn     = "Sign in"
	verbSignOut    = "Sign out"
)

// auditSpec is what a route's entry says before the handler has added to it.
type auditSpec struct {
	kind, verb string
	// The action in words, as the log has always shown it.
	action string
}

// auditRoutes is every route that changes something. One that is added and
// not put here, or in unauditedWrites, fails TestEveryWriteRouteIsAudited.
var auditRoutes = map[string]auditSpec{
	"POST /api/policies":             {kindTracing, verbCreate, "Create tracing policy"},
	"POST /api/policies/image-lock":  {kindTracing, verbCreate, "Image Lockdown"},
	"PUT /api/policies/{name}":       {kindTracing, verbChange, "Update tracing policy"},
	"PUT /api/policies/{name}/mode":  {kindTracing, verbChange, "Set tracing policy mode"},
	"DELETE /api/policies/{name}":    {kindTracing, verbDelete, "Delete tracing policy"},
	"PUT /api/mode":                  {kindTracing, verbChange, "Set all tracing policies to Monitoring"},
	"DELETE /api/discovery/profiles": {kindDiscovery, verbClear, "Clear behavior discovery"},

	"POST /api/templates":        {kindTemplate, verbCreate, "Create policy template"},
	"PUT /api/templates/{id}":    {kindTemplate, verbChange, "Update policy template"},
	"DELETE /api/templates/{id}": {kindTemplate, verbDelete, "Delete policy template"},

	"POST /api/cnp":          {kindNetwork, verbCreate, "Create network policy"},
	"PUT /api/cnp/{name}":    {kindNetwork, verbChange, "Update network policy"},
	"DELETE /api/cnp/{name}": {kindNetwork, verbDelete, "Delete network policy"},

	"POST /api/vap":                   {kindAdmission, verbCreate, "Create admission policy"},
	"PUT /api/vap/{name}":             {kindAdmission, verbChange, "Update admission policy"},
	"DELETE /api/vap/{name}":          {kindAdmission, verbDelete, "Delete admission policy"},
	"POST /api/vap-bindings":          {kindBinding, verbCreate, "Create admission binding"},
	"PUT /api/vap-bindings/{name}":    {kindBinding, verbChange, "Update admission binding"},
	"DELETE /api/vap-bindings/{name}": {kindBinding, verbDelete, "Delete admission binding"},

	"POST /api/signed-images/policies":          {kindAdmission, verbCreate, "Create Signed Images policy"},
	"PUT /api/signed-images/policies/{name}":    {kindAdmission, verbChange, "Update Signed Images policy"},
	"DELETE /api/signed-images/policies/{name}": {kindAdmission, verbDelete, "Delete Signed Images policy"},
	"POST /api/signed-images/bindings":          {kindBinding, verbCreate, "Create Signed Images binding"},
	"PUT /api/signed-images/bindings/{name}":    {kindBinding, verbChange, "Update Signed Images binding"},
	"DELETE /api/signed-images/bindings/{name}": {kindBinding, verbDelete, "Delete Signed Images binding"},

	"POST /api/quarantine":                     {kindPod, verbQuarantine, "Quarantine pod"},
	"DELETE /api/quarantine/{namespace}/{pod}": {kindPod, verbRelease, "Release pod"},

	"POST /api/registries":           {kindRegistry, verbCreate, "Add registry"},
	"PUT /api/registries/{id}":       {kindRegistry, verbChange, "Update registry"},
	"DELETE /api/registries/{id}":    {kindRegistry, verbDelete, "Delete registry"},
	"POST /api/registries/{id}/scan": {kindRegistry, verbScan, "Start registry scan"},
	"POST /api/registries/test":      {kindRegistry, verbTest, "Test registry filters"},

	"POST /api/alerts":         {kindAlert, verbCreate, "Create alert rule"},
	"PUT /api/alerts/{id}":     {kindAlert, verbChange, "Update alert rule"},
	"DELETE /api/alerts/{id}":  {kindAlert, verbDelete, "Delete alert rule"},
	"POST /api/alerts/test":    {kindAlert, verbTest, "Send test alert"},
	"POST /api/rsyslog":        {kindSyslog, verbCreate, "Create syslog config"},
	"PUT /api/rsyslog/{id}":    {kindSyslog, verbChange, "Update syslog config"},
	"DELETE /api/rsyslog/{id}": {kindSyslog, verbDelete, "Delete syslog config"},
	"POST /api/rsyslog/test":   {kindSyslog, verbTest, "Send test syslog"},

	"POST /api/users":                      {kindUser, verbCreate, "Create user"},
	"DELETE /api/users/{username}":         {kindUser, verbDelete, "Delete user"},
	"PUT /api/users/{username}/password":   {kindUser, verbChange, "Change user password"},
	"PUT /api/users/{username}/namespaces": {kindUser, verbChange, "Set user namespaces"},
	"PUT /api/users/{username}/role":       {kindUser, verbChange, "Set user role"},
	"POST /api/roles":                      {kindRole, verbCreate, "Create role"},
	"PUT /api/roles/{name}":                {kindRole, verbChange, "Update role"},
	"DELETE /api/roles/{name}":             {kindRole, verbDelete, "Delete role"},

	"PUT /api/settings/session-ttl":       {kindSessionTTL, verbChange, "Set session timeout"},
	"PUT /api/security-events/retention":  {kindRetention, verbChange, "Set security event retention"},
	"PUT /api/admission-events/retention": {kindRetention, verbChange, "Set admission event retention"},
	"PUT /api/network-topology/retention": {kindRetention, verbChange, "Set topology history retention"},
	"PUT /api/audit/retention":            {kindRetention, verbChange, "Set audit log retention"},
	"PUT /api/settings/internal-networks": {kindNetworks, verbChange, "Set internal networks"},
	"PUT /api/settings/directory":         {kindDirectory, verbChange, "Set Active Directory settings"},
	"POST /api/settings/directory/test":   {kindDirectory, verbTest, "Test Active Directory settings"},
	"PUT /api/settings/ldap":              {kindLDAP, verbChange, "Set LDAP settings"},
	"POST /api/settings/ldap/test":        {kindLDAP, verbTest, "Test LDAP settings"},

	"POST /api/settings/directory/certificate": {kindDirectory, verbTest, "Get the Active Directory server's certificate"},
	"POST /api/settings/ldap/certificate":      {kindLDAP, verbTest, "Get the LDAP server's certificate"},
}

// unauditedWrites is every route that is not a GET and changes nothing, with
// why.
var unauditedWrites = map[string]string{
	"POST /api/policies/preview": "renders a form as YAML; nothing is saved",
	"POST /api/selector-preview": "lists the pods a selector matches; nothing is saved",
}

// Sign-in and sign-out are recorded by their own handlers: they are outside
// the session the middleware sits behind.
var selfAuditedRoutes = map[string]bool{
	http.MethodPost + " /api/auth/login":  true,
	http.MethodPost + " /api/auth/logout": true,
}

const (
	plain     = audit.Plain
	secret    = audit.Secret
	secretURL = audit.SecretURL
	omit      = audit.Omit
)

// auditKinds says, for each kind of thing, how every one of its fields is
// written into the log. A kind whose schema is nil is a Kubernetes manifest:
// its fields are not Sentinel's to list, and it holds no credential of
// Sentinel's.
//
// An id is one Sentinel made up: the thing is known by its name, and the
// request's path has the id.
//
// Everything else is listed field by field, and a field that is not listed is
// recorded as a secret: only that it was set, changed or removed.
// TestEveryAuditedFieldIsClassified fails for a field that is added to one of
// these types and not put here, so adding one means deciding.
var auditKinds = map[string]audit.Schema{
	kindTracing:   nil,
	kindNetwork:   nil,
	kindAdmission: nil,
	kindBinding:   nil,

	// k8s.Quarantined
	kindPod: {
		"label": {Class: plain}, "quarantinedBy": {Class: plain}, "quarantinedAt": {Class: plain}, "policy": {Class: plain},
		"podTemplateHash": {Class: plain}, "kept": {Class: plain}, "keptFrom": {Class: plain}, "notKept": {Class: plain},
	},
	kindSession: userFields,
	kindUser:    userFields,

	// k8s.CustomTemplate, with its YAML read as the manifest it is.
	kindTemplate: {
		"id": {Class: omit}, "name": {Class: plain}, "description": {Class: plain},
		"tags": {Class: plain}, "category": {Class: plain},
		"yaml": {Class: plain}, "yaml.*": {Class: plain},
	},
	kindDiscovery: {"profiles": {Class: plain}, "namespaces": {Class: plain}},
	// registry.Config
	kindRegistry: {
		"id": {Class: omit}, "name": {Class: plain}, "type": {Class: plain}, "url": {Class: plain},
		"username": {Class: plain}, "password": {Class: secret}, "filters": {Class: plain},
		"intervalDays": {Class: plain}, "skipTLSVerify": {Class: plain}, "caCert": {Class: plain},
	},
	// alert.AlertRule. Whoever holds the webhook URL can post to the channel.
	kindAlert: {
		"id": {Class: omit}, "name": {Class: plain}, "webhookURL": {Class: secretURL},
		"eventTypes": {Class: plain}, "severities": {Class: plain}, "namespaces": {Class: plain},
		"policies": {Class: plain}, "cooldownMin": {Class: plain}, "enabled": {Class: plain},
	},
	// rsyslog.Config
	kindSyslog: {
		"id": {Class: omit}, "name": {Class: plain}, "host": {Class: plain}, "port": {Class: plain},
		"protocol": {Class: plain}, "facility": {Class: plain}, "eventTypes": {Class: plain},
		"severities": {Class: plain}, "namespaces": {Class: plain}, "policies": {Class: plain},
		"enabled": {Class: plain},
	},
	// auth.RoleDef
	kindRole:       {"name": {Class: plain}, "permissions.*": {Class: plain}, "builtIn": {Class: plain}},
	kindSessionTTL: {"sessionTTL": {Class: plain}},
	// security.RetentionConfig, admission.RetentionConfig, k8s.TopoHistoryConfig
	kindRetention: {
		"maxWarnings": {Class: plain}, "maxCriticals": {Class: plain}, "ttlDays": {Class: plain},
		"maxEvents": {Class: plain}, "days": {Class: plain},
	},
	// k8s.InternalNetwork, as a list
	kindNetworks:  {"networks.name": {Class: plain}, "networks.cidr": {Class: plain}},
	kindDirectory: directoryFields,
	kindLDAP:      directoryFields,
}

// auth.DirectoryConfig, of Active Directory or of LDAP.
var directoryFields = audit.Schema{
	"enabled": {Class: plain}, "url": {Class: plain}, "tlsServerName": {Class: plain},
	"caCert": {Class: plain}, "bindDN": {Class: plain}, "bindPassword": {Class: secret},
	"baseDN": {Class: plain}, "mappings.group": {Class: plain}, "mappings.role": {Class: plain},
	"mappings.namespaces": {Class: plain},
	// What an LDAP directory adds.
	"userAttribute": {Class: plain}, "userFilter": {Class: plain}, "groups": {Class: plain}, "groupBaseDN": {Class: plain},
	// A test names the account it looked up.
	"username": {Class: plain},
}

// auth.User. The hash is not the password, and is no more to be read here.
var userFields = audit.Schema{
	"username": {Class: plain}, "passHash": {Class: secret, As: "password"}, "role": {Class: plain},
	"namespaces": {Class: plain}, "mustChangePassword": {Class: plain}, "createdAt": {Class: omit},
	"passwordChangedAt": {Class: omit}, "session": {Class: omit}, "source": {Class: plain}, "assigned": {Class: plain},
}
