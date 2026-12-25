package publication

import "strings"

func lineageVersion(version string, hash *string) string {
	if hash != nil {
		return strings.TrimSuffix(version, ".v1") + ".v2"
	}
	return version
}

func recoverySourceKind(hash *string) string {
	if hash != nil {
		return "failed_run_recovery"
	}
	return ""
}
