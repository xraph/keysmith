package keysmith

import (
	"strings"
	"unicode"

	"github.com/xraph/keysmith/key"
)

const (
	// hintTail is how many trailing characters a hint shows, as many as
	// key.Key.Hint keeps.
	hintTail = 4
	// hintMinSecret is the shortest secret a hint shows the tail of.
	hintMinSecret = 24
	// hintMaxPrefix caps the prefix a hint repeats.
	hintMaxPrefix = 32
	// hintMask stands for the part a hint leaves out.
	hintMask = "…"
)

// redactKey turns whatever a caller presented as a key into something safe
// to log: "sk_live_…a3f8". The tail matches key.Key.Hint, so an operator can
// find the key it belongs to.
//
// The input failed validation, so it may be anything, a password included.
// The prefix is shown only in front of an environment Keysmith knows, and the
// tail only when enough stays hidden.
func redactKey(raw string) string {
	prefix, secret := "", raw
	if i := strings.LastIndexByte(raw, '_'); i >= 0 {
		head := raw[:i]
		for _, env := range []key.Environment{key.EnvLive, key.EnvTest, key.EnvStaging} {
			if p, ok := strings.CutSuffix(head, "_"+string(env)); ok && p != "" && len(p) <= hintMaxPrefix && printable(p) {
				prefix, secret = raw[:i+1], raw[i+1:]
			}
		}
	}
	r := []rune(secret)
	if len(r) < hintMinSecret {
		return hintMask
	}
	tail := string(r[len(r)-hintTail:])
	if !printable(tail) {
		return hintMask
	}
	return prefix + hintMask + tail
}

// printable reports whether s can go into a log line as it is.
func printable(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return !unicode.IsGraphic(r) || r == unicode.ReplacementChar }) < 0
}
