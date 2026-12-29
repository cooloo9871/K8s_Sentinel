package eventfile

import "unicode/utf8"

// Cut is what a text ends with when it was longer than is stored.
const Cut = "… [truncated]"

// Shorten returns text in at most limit bytes: itself, or its start up to the
// end of a character and Cut. What a policy or a process puts in an event has
// no limit of its own, and a list of thousands of them is held in memory and
// written to disk whole.
func Shorten(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	end := max(limit-len(Cut), 0)
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end] + Cut
}

// ShortenAll shortens each of texts where it stands.
func ShortenAll(limit int, texts ...*string) {
	for _, t := range texts {
		*t = Shorten(*t, limit)
	}
}
