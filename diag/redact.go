package diag

import (
	"bytes"
	"regexp"
	"strings"
)

// Redactor masks secrets in a file or a text before it enters a bundle or a result. name is the
// path or the member name, so a redactor may treat a kind of file specially. Redact must be
// safe to call from several goroutines and must not grow the data without bound.
type Redactor interface {
	Name() string
	Redact(name string, data []byte) []byte
}

// Rule is one regular expression and its replacement ($1 and so on work).
type Rule struct {
	Pattern *regexp.Regexp
	Replace string
}

// RuleRedactor applies its rules in order.
type RuleRedactor struct {
	Label string
	Rules []Rule
}

// Name returns the label.
func (r *RuleRedactor) Name() string { return r.Label }

// Redact applies the rules.
func (r *RuleRedactor) Redact(_ string, data []byte) []byte {
	for _, rule := range r.Rules {
		data = rule.Pattern.ReplaceAll(data, []byte(rule.Replace))
	}
	return data
}

// Mask is what a redacted value becomes.
const Mask = "***REDACTED***"

// secretWords are the names whose value is secret, in any config syntax (key = value, key: value,
// "key": "value", key value, --key=value, XML-ish attributes).
const secretWords = `pass(?:word|wd|phrase)?|secret|token|psk|api[-_]?key|private[-_]?key|auth[-_]?key|access[-_]?key|credentials?|community|shared[-_]?key|kek|salt|opc?|ki|k|eap[-_]?pass\w*|\w*(?:_|-)(?:secret|token|password|passwd|psk)|(?:secret|token|password|passwd|psk)(?:_|-)\w*`

// DefaultRules are the rules every redactor starts with. They err on the side of masking.
var DefaultRules = []Rule{
	// PEM private keys, whole blocks.
	{regexp.MustCompile(`(?s)-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY|ENCRYPTED [A-Z ]*KEY|PGP PRIVATE KEY BLOCK)-----.*?(?:-----END [A-Z0-9 ]*-----|$)`), "-----BEGIN $1-----\n" + Mask + "\n-----END $1-----"},
	// URLs with credentials: scheme://user:pass@host.
	{regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^\s:/@"']+):[^\s@/"']+@`), "$1:" + Mask + "@"},
	// Authorization headers and bearer tokens.
	{regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?(?:bearer|basic|digest)\s+)[^\s"',;]+`), "${1}" + Mask},
	{regexp.MustCompile(`(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{12,}`), "${1}" + Mask},
	// name = value, name: value, "name": "value", name value (the name at a word boundary,
	// alone or at the end of a longer name: db_password, client-secret).
	{regexp.MustCompile(`(?im)((?:^|[\s"'.\[({,;-])(?:` + secretWords + `)["']?\s*[:=]\s*)("[^"\n]*"|'[^'\n]*'|[^\s"',;#\]})]+)`), "${1}\"" + Mask + "\""},
	// the same words followed only by whitespace (keepalived "auth_pass x", OpenVPN, FRR "password x").
	{regexp.MustCompile(`(?im)^(\s*(?:auth_pass|password|secret|enable password|key|psk|community|shared-secret)\s+)\S+`), "${1}" + Mask},
	// a long hex or base64 run after a key-ish name on the same line was caught above; a bare 64-hex
	// string (an AKA key, a SHA-256 key) is masked too.
	{regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`), Mask},
}

// NewRedactor returns a redactor with DefaultRules followed by extra product rules.
func NewRedactor(label string, extra ...Rule) *RuleRedactor {
	rules := append([]Rule{}, DefaultRules...)
	return &RuleRedactor{Label: label, Rules: append(rules, extra...)}
}

// Default is the redactor used when a product gives none.
var Default Redactor = NewRedactor("default")

// RedactString redacts text line by line (the journal and the tool outputs), keeping it valid UTF-8.
func RedactString(r Redactor, name, s string) string {
	if r == nil {
		r = Default
	}
	return string(r.Redact(name, []byte(strings.ToValidUTF8(s, "?"))))
}

// neverFile reports files a bundle never carries, redacted or not: private key files and sealed
// credentials.
func neverFile(path string) bool {
	l := strings.ToLower(path)
	for _, suf := range []string{".key", ".cred", ".p12", ".pfx", ".jks", ".kdb", "id_rsa", "id_ed25519", "id_ecdsa", ".age", ".gpg", ".sqlite", ".db"} {
		if strings.HasSuffix(l, suf) {
			return true
		}
	}
	return bytes.Contains([]byte(l), []byte("/private/"))
}
