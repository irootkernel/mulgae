//go:build darwin && arm64

package process

import "testing"

func TestCleanExecRejectsMalformedArgumentsBeforeExec(t *testing.T) {
	for _, argv := range [][]string{
		{"mulgae", cleanExecHiddenArgument},
		{"mulgae", cleanExecHiddenArgument, "relative"},
		{"mulgae", cleanExecHiddenArgument, "/usr/bin/../bin/sh"},
	} {
		if handled, err := ExecInheritedDirectory(argv); !handled || err == nil {
			t.Fatalf("malformed clean-exec arguments %q: handled=%t, error=%v", argv, handled, err)
		}
	}
}
