package domain

import "regexp"

var (
	// AbsolutePathPattern matches an absolute path that export redaction
	// replaces.
	AbsolutePathPattern = regexp.MustCompile(`(?m)(^|[\s("'])/(?:[^\s"')]+)`)
	// SecretPattern matches a secret that makes export redaction refuse a
	// value.
	SecretPattern = regexp.MustCompile(`(?i)(?:api[_-]?key|access[_-]?key|secret|token|password|authorization|cookie|x-api-key|client_secret)\s*[:=]\s*[^\s,;]+|\bbearer\s+[a-z0-9._~+/-]+=*|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?-i:(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|sk_(?:live|test)_[A-Za-z0-9]{20,}))`)
)

// RedactionWouldAlter reports whether Mulgae's export redaction would refuse
// or rewrite value.
func RedactionWouldAlter(value string) bool {
	return SecretPattern.MatchString(value) || AbsolutePathPattern.MatchString(value)
}
