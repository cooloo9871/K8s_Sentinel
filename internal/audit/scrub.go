package audit

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Withheld stands where something was taken out of what is written down.
const Withheld = "(withheld)"

// Scrub takes out of a text what is a credential by its shape, whatever field
// the text was in. It is applied to every value and every reason that is
// written down, on top of what is withheld by where it is (see manifestField
// and Schema).
//
// It is meant to leave ordinary text alone. A name, an image reference, a
// selector, a command-line switch or a CEL expression that merely has the word
// token or password in it is not a credential, and an auditor needs to read it
// as it was written. So a rule fires only on one of the shapes below, and,
// where the shape is a name with a value, only when the value does not read
// as an ordinary word (see ordinary): "--anonymous-auth=false", "auth: none"
// and "session=sticky" stay as they are.
//
//   - a private key: a PEM block (a certificate beside it is kept), the same
//     in base64, an SSH2 or a PuTTY key file;
//   - a URL: its account always; with hostOnly (the reason a request failed
//     with) its path and query too; otherwise its path only when the host or
//     the path says it is a webhook, whose path is its credential;
//   - "account:password@host" where no scheme makes it a URL (an image
//     reference with a digest is not that, nor is "oidc:alice@example.com");
//   - a token of a known make (GitHub, Slack, AWS, a JWT...) or a long run of
//     letters and digits mixed the way only a generated secret is;
//   - "Bearer x" or "Basic x" where x is not a word;
//   - a command-line flag whose name ends in a credential's, with its value:
//     "--token x", "-password=x"; "-u account:password"; "-p x" after sshpass
//     or a login command;
//   - a name that ends in a credential's with "=", ":=" or "=>" and a value,
//     with or without space around it: "password=x", "password = x",
//     "access_key=x", "?sig=x";
//   - the same with the name in quotes: "apiKey": "x", 'password': 'x';
//   - a line, or an item of a list, that is such a name, a colon and one word
//     or one quoted text: "api_key: x"; for a password also when the value is
//     on the next line;
//   - a header that carries a credential, whole: "Authorization: ...",
//     "Cookie: a=b; c=d", "X-Api-Key:x".
//
// A password's name (password, passwd, passphrase, passcode, pwd, pw) is a
// known place for a secret: its value is withheld whatever it looks like,
// unless it is one of a few words that say there is none (true, none,
// required...). Under any other credential's name (token, secret, key, auth,
// session...) a value that reads as an ordinary word is kept.
//
// What this does not recognise is listed in docs/features.md, "Audit Log".
func Scrub(s string, hostOnly bool) string {
	if s == "" {
		return s
	}
	s = unhide(foldWidth(s))
	// A block that is a key or a certificate is taken whole: a private key
	// goes, anything else (a certificate) stays and is not read for tokens,
	// which its lines would look like.
	var out strings.Builder
	for {
		loc := keyBlock.FindStringSubmatchIndex(s)
		if loc == nil {
			break
		}
		out.WriteString(scrubText(s[:loc[0]], hostOnly))
		block := s[loc[0]:loc[1]]
		switch {
		case loc[2] >= 0 && strings.Contains(s[loc[2]:loc[3]], "PRIVATE KEY"), loc[4] >= 0 && privateInBase64(block), loc[6] >= 0:
			out.WriteString(Withheld)
		default:
			out.WriteString(block)
		}
		s = s[loc[1]:]
	}
	out.WriteString(scrubText(s, hostOnly))
	return out.String()
}

// A PEM block (or an SSH2 one, which has four dashes and spaces), to its end
// or, cut short, to the end of the text; a PEM block in base64, which is what
// a manifest carries a CA bundle as; and the private lines of a PuTTY key.
var keyBlock = regexp.MustCompile(`-{4,5} ?BEGIN ([A-Z0-9 ]+?) ?-{4,5}(?s:.*?)(?:-{4,5} ?END [A-Z0-9 ]+? ?-{4,5}|$)|(LS0tLS1CRUdJTi[A-Za-z0-9+/=\s]+)|(Private-Lines:(?s:.*?)(?:Private-MAC:[^\n]*|$))`)

// privateInBase64 reports whether a PEM block in base64 has a private key in
// it. One that cannot be read to its end is taken for one.
func privateInBase64(block string) bool {
	block = strings.TrimRight(strings.Join(strings.Fields(block), ""), "=")
	data, err := base64.RawStdEncoding.DecodeString(block[:len(block)-len(block)%4])
	return err != nil || !bytes.Contains(data, []byte("CERTIFICATE")) || bytes.Contains(data, []byte("PRIVATE"))
}

// A URL wherever one is quoted: everything up to what cannot be part of one.
var urlShaped = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)

// A webhook written without its scheme: its path is its credential all the
// same.
var hookShaped = regexp.MustCompile(`(?i)\b((?:hooks\.[\w-]+\.[\w.-]+|[\w.-]*webhook[\w-]*\.[\w.-]+))/[^\s"'<>…][^\s"'<>]*`)

// hook reports whether a URL is a webhook's by its host or its path: what
// comes after the host is then what lets anyone post to it.
var hook = regexp.MustCompile(`(?i)hook|/bot|^(?:chat\.googleapis\.com|api\.telegram\.org|events\.pagerduty\.com|notify-api\.line\.me|oapi\.dingtalk\.com|qyapi\.weixin\.qq\.com|api\.pushover\.net)$`)

// "account:password@host" at the start of a word.
var userinfo = regexp.MustCompile(`(^|[\s"'=(\[,])([^\s:/@"'=,()\[\]]+):([^\s/@"']+)@([\w\[][\w.\-\]]*)`)

// What stands before the @ of a mail address, as far as one can tell.
var mailbox = regexp.MustCompile(`^[a-z][a-z.+-]*\d{0,3}$`)

// Tokens whose make says what they are.
var knownToken = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)`)

// "sk-..." is a key of several makes, and the start of many a name: it is a
// key when what follows is mixed as a generated text is.
var skToken = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`)

// A run long enough to be a generated secret; whether it is one is for
// generated to say.
var longRun = regexp.MustCompile(`[A-Za-z0-9_+=-]{32,}`)

// generated reports whether a run of letters and digits is mixed the way a
// random one is: upper case, lower case and digits, changing from one to
// another at nearly every other character. A word, a camel-case name or a hex
// digest is not.
func generated(run string) bool {
	seen, changes := mix(run)
	return seen[1] && seen[2] && seen[3] && changes*100 >= 45*(len(run)-1)
}

// mix is which of digits, lower case and upper case a text has, and how often
// it changes from one to another.
func mix(run string) (seen [4]bool, changes int) {
	class := func(c byte) int {
		switch {
		case c >= '0' && c <= '9':
			return 1
		case c >= 'a' && c <= 'z':
			return 2
		case c >= 'A' && c <= 'Z':
			return 3
		}
		return 0
	}
	for i := 0; i < len(run); i++ {
		c := class(run[i])
		seen[c] = true
		if i > 0 && c != class(run[i-1]) {
			changes++
		}
	}
	return seen, changes
}

// What an Authorization header carries, wherever it is quoted. Whether what
// follows the word is a token is for ordinary to say.
var bearer = regexp.MustCompile(`(?i)\b(bearer|basic)(:?[ \t]+)([A-Za-z0-9._~+/=-]+)`)

// The names of a password: a known place for a secret.
const passwordName = `(?:[\w.-]*(?:password|passwd|passphrase|passcode|pwd)|(?:[\w.-]*[_.-])?(?:pass|pw))s?`

// What the name of any other credential ends in. A name that only has such a
// word in it ("token-broker", "secret-store") is not a credential's, and a
// short one must be a word of its own ("spin" is not a pin).
const credentialName = `(?:[\w.-]*(?:secret|token|credential|api[-_]?key|access[-_]?key|private[-_]?key|auth(?:orization)?|signature|session[-_]?id)|(?:[\w.-]*[_.-])?(?:key|sig|session|sid|access|pin|otp|cookie))s?`

const anyName = `(?:` + passwordName + `|` + credentialName + `)`

var isPassword = regexp.MustCompile(`(?i)^` + passwordName + `$`)

// A value: a quoted text, or what runs up to a space or a separator.
const valueShape = `("[^"\n]*"|'[^'\n]*'|[^\s,;&"']+)`

// A flag named for a credential and its value: "--token x", "-password=x".
// It starts a word, so "non-auth operators" is not one.
var flagCredential = regexp.MustCompile(`(?i)(^|[\s"'\[(,])(--?` + anyName + `)(=|[ \t]+)` + valueShape)

// flagName is such a flag alone, as one item of an argument list has it.
var flagName = regexp.MustCompile(`(?i)^--?` + anyName + `$`)

// "-u account:password", as curl and others take it.
var userFlag = regexp.MustCompile(`(^|\s)(-u|--user)([ \t]+|=)([^\s:]+):(\S+)`)

// What "-u" takes when it is not an account and its password: a user and a
// group, by number or by name.
var userAndGroup = regexp.MustCompile(`^(?:\d+:\d+|[a-z_][a-z_-]*:[a-z_][a-z_-]*)$`)

var loginCommand = regexp.MustCompile(`(?i)^(?:sshpass|login)$`)

// "-p x" where the command says it is a password: sshpass, and a login.
var passFlag = regexp.MustCompile(`(?i)(\b(?:sshpass|login)\b[^\n|;&]*?\s-p[ \t]+)(\S+)`)

// A credential's name, "=" (or ":=", "=>") and its value, with or without
// space around it. The value does not start with "=" or "~", so a comparison
// ("token == x") is not one.
var assigned = regexp.MustCompile(`(?i)\b(` + anyName + `)([ \t]*(?:=>|:=|=)[ \t]*)("[^"\n]*"|'[^'\n]*'|[^\s,;&"'=~>][^\s,;&"']*)`)

// The same with the name in quotes, as JSON and others have it.
var quotedName = regexp.MustCompile(`(?i)(["']` + anyName + `["']\s*(?::|=>|=)\s*)("[^"\n]*"|'[^'\n]*')`)

// A line, or an item of a list, that is a credential's name, a colon and one
// word or one quoted text: a setting in a file. One word, so "password: must
// not be set" is not one.
var lineCredential = regexp.MustCompile(`(?im)(^[ \t]*|[,;{][ \t]*)(` + anyName + `)(:[ \t]+)("[^"\n]*"|'[^'\n]*'|[^\s,;]+)[ \t]*($|[,;}])`)

// A password's name and colon with the value alone on the next line, as YAML
// may have it.
var nextLine = regexp.MustCompile(`(?im)^([ \t]*` + passwordName + `:[ \t]*[|>]?[-+]?[ \t]*\n[ \t]+)(\S+)[ \t]*$`)

// A header that carries a credential, with everything it carries.
var header = regexp.MustCompile(`(?im)(^[ \t]*|[,;{"'][ \t]*)((?:proxy-)?authorization|(?:set-)?cookie|x-[\w-]*(?:key|token|auth|secret|signature)):([ \t]*)([^\n"',]+)`)

// Words that say there is no secret here, under a password's name.
var noSecret = regexp.MustCompile(`(?i)^(?:true|false|yes|no|none|null|nil|required|optional|enabled|disabled|set|unset|empty|hidden|redacted|\$[{(]?\w+[})]?|<[^>]*>|\{\{.*\}\}|%[sv]|\*+)$`)

// What reads as an ordinary word and not as a secret: a word in lower case
// (or capitalised, or a short one in capitals), with one digit after it at
// most; words joined by "-", "_" or "."; a small number, with a unit or not;
// two numbers or two words with a colon between (a user and a group); a
// version; a path. A list of such with commas is one too.
var word = regexp.MustCompile(`^(?:[A-Z]?[a-z]+(?:[-_.:][a-z]+)*\d?|[A-Z]{1,8}|\d{1,3}[a-z%]{0,2}|\d+:\d+|v?\d+(?:\.\d+)+|/[\w./*-]*)$`)

// ordinary reports whether the value beside a credential's name is no
// credential. Quotes around it are not part of it.
func ordinary(name, value string) bool {
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
		value = value[1 : len(value)-1]
	}
	if value == "" || strings.Contains(value, Withheld) || noSecret.MatchString(value) || !strings.ContainsFunc(value, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
		return true
	}
	if isPassword.MatchString(strings.TrimLeft(name, "-")) {
		return false
	}
	for _, part := range strings.Split(value, ",") {
		if !word.MatchString(part) || len(part) > 24 {
			return false
		}
	}
	return true
}

// closing splits what closes a quotation or a bracket off the end of a value
// that was not quoted itself: in "a == '--auth=x')" the value is x.
func closing(value string) (string, string) {
	if value != "" && (value[0] == '"' || value[0] == '\'') || strings.HasSuffix(value, Withheld) {
		return value, ""
	}
	core := strings.TrimRight(value, `'")]}.`)
	return core, value[len(core):]
}

func scrubText(s string, hostOnly bool) string {
	if s == "" {
		return s
	}
	s = urlShaped.ReplaceAllStringFunc(s, func(raw string) string { return scrubURL(raw, hostOnly) })
	s = hookShaped.ReplaceAllString(s, "${1}/…")
	s = replaceIndexed(userinfo, s, func(m []string, rest string) string {
		// An image by its digest: "app:1.2@sha256:...".
		if (strings.HasPrefix(m[4], "sha") || strings.HasPrefix(m[4], "blake")) && strings.HasPrefix(rest, ":") {
			return m[0]
		}
		// A mail address with a word and a colon before it ("mailto:",
		// "oidc:"): nothing follows the host that a connection would have.
		if mailbox.MatchString(m[3]) && strings.Contains(m[4], ".") && !strings.HasPrefix(rest, ":") && !strings.HasPrefix(rest, "/") && !strings.HasPrefix(rest, "(") {
			return m[0]
		}
		return m[1] + Withheld + "@" + m[4]
	})
	s = knownToken.ReplaceAllString(s, Withheld)
	s = skToken.ReplaceAllStringFunc(s, func(run string) string {
		if seen, _ := mix(run[3:]); seen[1] && seen[2] && seen[3] {
			return Withheld
		}
		return run
	})
	s = longRun.ReplaceAllStringFunc(s, func(run string) string {
		if generated(run) {
			return Withheld
		}
		return run
	})
	s = replaceIndexed(header, s, func(m []string, _ string) string {
		if value := strings.TrimSpace(m[4]); ordinary("", value) && !strings.ContainsAny(value, " \t=") {
			return m[0]
		}
		return m[1] + m[2] + ":" + m[3] + Withheld
	})
	s = replaceIndexed(bearer, s, func(m []string, _ string) string {
		token, after := closing(m[3])
		if len(token) < 8 || ordinary("", token) {
			return m[0]
		}
		return m[1] + m[2] + Withheld + after
	})
	// A name and its value, in each of the ways they are written together.
	// What stands between them stays as it was written.
	pair := func(re *regexp.Regexp, before, name, sep, value int) {
		s = replaceIndexed(re, s, func(m []string, _ string) string {
			core, after := closing(m[value])
			if ordinary(m[name], core) {
				return m[0]
			}
			head := ""
			if before > 0 {
				head = m[before]
			}
			out := head + m[name] + m[sep] + Withheld + after
			if len(m) > value+1 {
				out += m[value+1]
			}
			return out
		})
	}
	pair(flagCredential, 1, 2, 3, 4)
	s = replaceIndexed(userFlag, s, func(m []string, _ string) string {
		core, after := closing(m[5])
		if userAndGroup.MatchString(m[4] + ":" + core) {
			return m[0]
		}
		return m[1] + m[2] + m[3] + m[4] + ":" + Withheld + after
	})
	s = passFlag.ReplaceAllString(s, "${1}"+Withheld)
	pair(assigned, 0, 1, 2, 3)
	s = replaceIndexed(quotedName, s, func(m []string, _ string) string {
		if ordinary(strings.Trim(strings.TrimRight(strings.TrimSpace(m[1]), ":=> \t\n"), `"'`), m[2]) {
			return m[0]
		}
		return m[1] + m[2][:1] + Withheld + m[2][:1]
	})
	pair(lineCredential, 1, 2, 3, 4)
	return nextLine.ReplaceAllString(s, "${1}"+Withheld)
}

// replaceIndexed replaces each match of re by what fn makes of its groups and
// of the text that follows it.
func replaceIndexed(re *regexp.Regexp, s string, fn func(groups []string, rest string) string) string {
	locs := re.FindAllStringSubmatchIndex(s, -1)
	if locs == nil {
		return s
	}
	var out strings.Builder
	last := 0
	for _, loc := range locs {
		groups := make([]string, len(loc)/2)
		for i := range groups {
			if loc[2*i] >= 0 {
				groups[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		out.WriteString(s[last:loc[0]])
		out.WriteString(fn(groups, s[loc[1]:]))
		last = loc[1]
	}
	out.WriteString(s[last:])
	return out.String()
}

// ScrubArgs scrubs the items of a list, each as Scrub does, and withholds the
// item after a flag named for a credential, unless it is an ordinary word
// ("--password", "x"), and the one after "-p" once sshpass or login was among
// them.
func ScrubArgs(items []string) []string {
	out := make([]string, len(items))
	login := false
	for i, item := range items {
		if i > 0 && login && items[i-1] == "-p" {
			out[i] = Withheld
			continue
		}
		login = login || loginCommand.MatchString(item)
		if flag := strings.TrimSpace(items[max(i-1, 0)]); i > 0 && flagName.MatchString(flag) && !ordinary(flag, item) {
			out[i] = Withheld
			continue
		}
		out[i] = Scrub(item, false)
	}
	return out
}

// foldWidth turns the full-width forms of ASCII into ASCII, so that a name
// written in them is read as the name it is.
func foldWidth(s string) string {
	wide := func(r rune) bool { return r >= 0xFF01 && r <= 0xFF5E }
	if !strings.ContainsFunc(s, wide) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if wide(r) {
			return r - 0xFEE0
		}
		return r
	}, s)
}

// unhide takes out what cannot be seen between two letters (a zero-width
// space or joiner, a soft hyphen), so that a name with one in it is read as
// the name it looks like. Between other characters they stay: some scripts
// are written with them.
func unhide(s string) string {
	hidden := func(r rune) bool { return r >= 0x200B && r <= 0x200D || r == 0x2060 || r == 0xFEFF || r == 0x00AD }
	if !strings.ContainsFunc(s, hidden) {
		return s
	}
	ascii := func(r rune) bool { return r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r)) }
	runes := []rune(s)
	out := make([]rune, 0, len(runes))
	for i, r := range runes {
		if hidden(r) && len(out) > 0 && ascii(out[len(out)-1]) {
			j := i + 1
			for j < len(runes) && hidden(runes[j]) {
				j++
			}
			if j < len(runes) && ascii(runes[j]) {
				continue
			}
		}
		out = append(out, r)
	}
	return string(out)
}

// A name and its value in a query.
var queryValue = regexp.MustCompile(`[^?#&=]+=[^&#]*`)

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
	case rest == "" && u.RawQuery == "" && u.Fragment == "":
		// Only an account was taken out: nothing came after the host to stand
		// for.
		return bare + trail
	case hostOnly, hook.MatchString(u.Hostname()), hook.MatchString(rest):
		return bare + "/…" + trail
	}
	// The path stays. A query is where a URL carries what it is let in by,
	// under any name: each value in it stays only when it is an ordinary word.
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		rest += queryValue.ReplaceAllStringFunc(raw[i:], func(pair string) string {
			at := strings.IndexByte(pair, '=')
			if ordinary("", pair[at+1:]) {
				return pair
			}
			return pair[:at+1] + Withheld
		})
	}
	return bare + rest + trail
}

// redactURL keeps the scheme and host of a URL and drops the rest.
func redactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return Withheld
	}
	if (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == "" {
		return u.Scheme + "://" + u.Host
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
