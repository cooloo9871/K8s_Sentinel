package audit

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Withheld stands where something was taken out of what is written down.
const Withheld = "(withheld)"

// A URL wherever one is quoted: everything up to what cannot be part of one.
var urlShaped = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)

// A credential written beside its name, as a header, a query or a connection
// string has it: "X-Api-Key: abc", "password=abc". The name stays, the value
// goes.
var namedCredential = regexp.MustCompile(`(?i)((?:pass(?:word|wd|phrase)?|pwd|secret|token|credential|api[-_]?key|private[-_]?key|authorization)[\w-]*["']?\s*[=:]\s*)((?:bearer|basic)\s+)?("[^"]*"|'[^']*'|[^\s,;&]+)`)

// And as a command line has it: "--token abc", "-password=abc".
var flagCredential = regexp.MustCompile(`(?i)(--?[\w-]*(?:pass|pwd|secret|token|credential|api[-_]?key|private[-_]?key|auth)[\w-]*)(?:=|\s+)("[^"]*"|'[^']*'|\S+)`)

// An account and its password before a host, where no scheme makes it a URL:
// "user:password@host".
var userinfo = regexp.MustCompile(`[^\s:/@"'=,]+:[^\s/@"']+@([\w\[])`)

// What an Authorization header carries, wherever it is quoted.
var bearer = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)

// Scrub takes out of a text what reads like a credential, whatever field the
// text was in: the account, path and query of a URL, a value written beside a
// credential's name, a bearer token. It is applied to every value and every
// reason that is written down, on top of what the schema withholds.
//
// A URL keeps its scheme and host. With hostOnly it keeps nothing else, since
// the path of a webhook is its credential; otherwise it keeps its path.
func Scrub(s string, hostOnly bool) string {
	if s == "" {
		return s
	}
	s = urlShaped.ReplaceAllStringFunc(s, func(raw string) string { return scrubURL(raw, hostOnly) })
	s = bearer.ReplaceAllString(s, "$1 "+Withheld)
	s = userinfo.ReplaceAllString(s, Withheld+"@$1")
	keep := func(re *regexp.Regexp, value int) func(string) string {
		return func(m string) string {
			parts := re.FindStringSubmatch(m)
			if strings.Contains(parts[value], Withheld) {
				return m
			}
			return strings.TrimRight(parts[1], " ") + " " + Withheld
		}
	}
	s = flagCredential.ReplaceAllStringFunc(s, keep(flagCredential, 2))
	return namedCredential.ReplaceAllStringFunc(s, func(m string) string {
		parts := namedCredential.FindStringSubmatch(m)
		if strings.Contains(parts[3], Withheld) {
			return m
		}
		return parts[1] + Withheld
	})
}

func scrubURL(raw string, hostOnly bool) string {
	// What follows a URL in a sentence is not part of it.
	trail := ""
	for len(raw) > 0 && strings.ContainsRune(".,;:)]}", rune(raw[len(raw)-1])) {
		trail = raw[len(raw)-1:] + trail
		raw = raw[:len(raw)-1]
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return Withheld + trail
	}
	bare := u.Scheme + "://" + u.Host
	rest := u.EscapedPath()
	if rest == "/" {
		rest = ""
	}
	switch {
	case u.User == nil && rest == "" && u.RawQuery == "" && u.Fragment == "":
		return raw + trail
	case hostOnly:
		return bare + "/…" + trail
	case u.RawQuery != "" || u.Fragment != "":
		return bare + rest + "?…" + trail
	}
	return bare + rest + trail
}

// redactURL keeps the scheme and host of a URL and drops the rest.
func redactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return Withheld
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// maskHeader keeps the name of an HTTP header written "Name: value".
func maskHeader(s string) string {
	if i := strings.IndexByte(s, ':'); i > 0 {
		return s[:i] + ": " + Withheld
	}
	return Withheld
}

// Limit cuts a text to at most max bytes, on a character, and marks the cut.
// What cannot be shown on a line (a newline, a control character) becomes a
// space: a name is one line, and an escaped character is six bytes in the
// file for one in the request.
func Limit(s string, max int) string {
	clean := true
	for i := 0; i < len(s) && i <= max; i++ {
		if s[i] < 0x20 || s[i] == 0x7f || s[i] >= utf8.RuneSelf {
			clean = false
			break
		}
	}
	if clean && len(s) <= max {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
