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

// Scrub takes out of a text what is a credential by its shape, whatever field
// the text was in. It is applied to every value and every reason that is
// written down, on top of what is withheld by where it is (see manifestField
// and Schema).
//
// It is meant to leave ordinary text alone. A name, an image reference, a
// selector or a CEL expression that merely has the word token or password in
// it is not a credential, and an auditor needs to read it as it was written.
// So a rule fires only on one of these shapes:
//
//   - a PEM block of a private key (a certificate beside it is kept);
//   - a URL: its account, and with hostOnly its path and query too, since the
//     path of a webhook is its credential; otherwise its query;
//   - "account:password@host" where no scheme makes it a URL (an image
//     reference with a digest is not that);
//   - a token of a known make (GitHub, Slack, AWS, a JWT...) or a long run of
//     letters and digits mixed the way only a generated secret is;
//   - "Bearer x" or "Basic x" where x reads like a token;
//   - a command-line flag whose name ends in a credential's, with its value:
//     "--token x", "-password=x", and "-u account:password";
//   - a name that ends in a credential's with "=" and a value right against
//     it, as a query or a connection string has it: "password=x",
//     "access_key=x", "?sig=x";
//   - the same in JSON: "apiKey": "x";
//   - a header or a line that is only such a name and one word: "X-Api-Key:
//     x", "Cookie: session=x".
//
// What this does not recognise is a secret with no such shape in a text with
// no such name beside it: a short password as a label value, a literal in a
// CEL expression, "AUTH x" in a Redis command, a path that is itself secret.
func Scrub(s string, hostOnly bool) string {
	if s == "" {
		return s
	}
	s = foldWidth(s)
	// A PEM block is taken whole: a private key goes, anything else (a
	// certificate) stays and is not read for tokens, which its lines would
	// look like.
	var out strings.Builder
	for {
		loc := pemBlock.FindStringSubmatchIndex(s)
		if loc == nil {
			break
		}
		out.WriteString(scrubText(s[:loc[0]], hostOnly))
		if strings.Contains(s[loc[2]:loc[3]], "PRIVATE KEY") {
			out.WriteString(Withheld)
		} else {
			out.WriteString(s[loc[0]:loc[1]])
		}
		s = s[loc[1]:]
	}
	out.WriteString(scrubText(s, hostOnly))
	return out.String()
}

// A PEM block, to its end or, cut short, to the end of the text.
var pemBlock = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+)-----(?s:.*?)(?:-----END [A-Z0-9 ]+-----|$)`)

// A URL wherever one is quoted: everything up to what cannot be part of one.
var urlShaped = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)

// "account:password@host" at the start of a word.
var userinfo = regexp.MustCompile(`(^|[\s"'=(\[,])([^\s:/@"'=,()\[\]]+):([^\s/@"']+)@([\w\[][\w.\-\]]*)`)

// Tokens whose make says what they are.
var knownToken = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*)`)

// A run long enough to be a generated secret; whether it is one is for
// generated to say.
var longRun = regexp.MustCompile(`[A-Za-z0-9_+=-]{32,}`)

// generated reports whether a run of letters and digits is mixed the way a
// random one is: upper case, lower case and digits, changing from one to
// another at nearly every other character. A word, a camel-case name or a hex
// digest is not.
func generated(run string) bool {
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
	seen := [4]bool{}
	changes := 0
	for i := 0; i < len(run); i++ {
		c := class(run[i])
		seen[c] = true
		if i > 0 && c != class(run[i-1]) {
			changes++
		}
	}
	return seen[1] && seen[2] && seen[3] && changes*100 >= 45*(len(run)-1)
}

// What an Authorization header carries, wherever it is quoted. Whether what
// follows the word is a token is for tokenLike to say.
var bearer = regexp.MustCompile(`(?i)\b(bearer|basic)[ \t]+([A-Za-z0-9._~+/=-]+)`)

// tokenLike reports whether a word after "Bearer" or "Basic" is a token and
// not the next word of a sentence: it has a digit or one of the marks a token
// has, or is longer than a word.
func tokenLike(s string) bool {
	return len(s) >= 20 || strings.ContainsAny(s, "0123456789=._~+/")
}

// What a credential's name ends in. A name that only has such a word in it
// ("token-broker", "secret-store") is not a credential's.
const credentialName = `(?:pass(?:word|wd|phrase)?|pwd|secret|token|credential|api[-_]?key|access[-_]?key|secret[-_]?key|private[-_]?key|auth(?:orization)?)s?`

// A flag named for a credential and its value: "--token x", "-password=x".
// It starts a word, so "non-auth operators" is not one.
var flagCredential = regexp.MustCompile(`(?i)(^|[\s"'\[(,])(--?[\w-]*` + credentialName + `)(?:=|[ \t]+)("[^"]*"|'[^']*'|[^\s,;]+)`)

// flagName is such a flag alone, as one item of an argument list has it.
var flagName = regexp.MustCompile(`(?i)^--?[\w-]*` + credentialName + `$`)

// "-u account:password", as curl and others take it.
var userFlag = regexp.MustCompile(`(^|\s)(-u|--user)[ \t]+([^\s:]+):(\S+)`)

// A credential's name with "=" and its value right against it. The value
// starts with a letter or a digit, so a comparison ("token == x") is not one.
var assigned = regexp.MustCompile(`(?i)\b([\w.-]*(?:` + credentialName + `|sig(?:nature)?|session(?:id)?|access|pin|otp|pw))=("[^"]*"|'[^']*'|[A-Za-z0-9][^\s,;&"'()]*)`)

// The same in JSON.
var jsonCredential = regexp.MustCompile(`(?i)("[\w.-]*` + credentialName + `"\s*:\s*)"[^"]*"`)

// A line, or an item of a list, that is a credential's name, a colon and one
// word: a header, or a setting in a file. One word, so "password: must not be
// set" is not one.
var headerCredential = regexp.MustCompile(`(?im)(^[ \t]*|[,;{][ \t]*)([\w-]*(?:` + credentialName + `|cookie|pw):[ \t]+)((?:bearer|basic)[ \t]+)?([^\s,;]+)[ \t]*($|[,;}])`)

func scrubText(s string, hostOnly bool) string {
	if s == "" {
		return s
	}
	s = urlShaped.ReplaceAllStringFunc(s, func(raw string) string { return scrubURL(raw, hostOnly) })
	s = replaceIndexed(userinfo, s, func(m []string, rest string) string {
		// An image by its digest: "app:1.2@sha256:...".
		if (strings.HasPrefix(m[4], "sha") || strings.HasPrefix(m[4], "blake")) && strings.HasPrefix(rest, ":") {
			return m[0]
		}
		return m[1] + Withheld + "@" + m[4]
	})
	s = knownToken.ReplaceAllString(s, Withheld)
	s = longRun.ReplaceAllStringFunc(s, func(run string) string {
		if generated(run) {
			return Withheld
		}
		return run
	})
	s = replaceIndexed(bearer, s, func(m []string, _ string) string {
		if !tokenLike(m[2]) {
			return m[0]
		}
		return m[1] + " " + Withheld
	})
	s = replaceIndexed(flagCredential, s, func(m []string, _ string) string {
		if strings.Contains(m[3], Withheld) {
			return m[0]
		}
		return m[1] + m[2] + " " + Withheld
	})
	s = userFlag.ReplaceAllString(s, "${1}${2} ${3}:"+Withheld)
	s = replaceIndexed(assigned, s, func(m []string, _ string) string {
		if strings.Contains(m[2], Withheld) {
			return m[0]
		}
		return m[1] + "=" + Withheld
	})
	s = jsonCredential.ReplaceAllString(s, "${1}"+Withheld)
	return replaceIndexed(headerCredential, s, func(m []string, _ string) string {
		if m[4] == Withheld {
			return m[0]
		}
		return m[1] + m[2] + Withheld + m[5]
	})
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
// item after a flag named for a credential: "--password", "x".
func ScrubArgs(items []string) []string {
	out := make([]string, len(items))
	for i, item := range items {
		if i > 0 && item != "" && flagName.MatchString(strings.TrimSpace(items[i-1])) {
			out[i] = Withheld
			continue
		}
		out[i] = Scrub(item, true)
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
