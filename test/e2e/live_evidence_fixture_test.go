//go:build darwin && arm64

package e2e

import "github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"

func liveEvidenceReport() string {
	return binaryfixture.LiveEvidenceReport()
}
