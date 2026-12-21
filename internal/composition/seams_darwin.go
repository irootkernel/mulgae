//go:build darwin && arm64

package composition

import (
	"context"
	"os"

	"github.com/irootkernel/mulgae/internal/adapters/environment"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	appconfig "github.com/irootkernel/mulgae/internal/app/config"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/entrypoint/mulgae"
	"github.com/irootkernel/mulgae/internal/ports"
)

// runtimeSeams holds package-internal boundary overrides for isolated
// in-process composition tests. Its zero value preserves exact production
// defaults, including signal registration, working-directory resolution,
// ambient context capture, process environment lookup, and real adapters.
type runtimeSeams struct {
	ctx                  context.Context
	workingDir           string
	ambientSet           bool
	ambient              mulgae.AmbientContext
	lookupEnv            func(string) (string, bool)
	accounts             appconfig.AccountObserver
	environmentInspector ports.EnvironmentInspector
	providerVersions     ports.ProviderVersionObserver
	terminalObserver     ports.TerminalRuntimeObserver
	projectReader        ports.TrustedProjectReader
	lockTransport        ports.ReviewLockTransport
	reviewRuns           reviewrun.RunService
	herdrBaseDir         string
	catalog              *builtin.Catalog
	validator            *jsonschema.Validator
}

func (seams runtimeSeams) envLookup() func(string) (string, bool) {
	if seams.lookupEnv != nil {
		return seams.lookupEnv
	}
	return os.LookupEnv
}

func (seams runtimeSeams) getenv(key string) string {
	value, _ := seams.envLookup()(key)
	return value
}

func (seams runtimeSeams) accountObserver() appconfig.AccountObserver {
	if seams.accounts != nil {
		return seams.accounts
	}
	return environment.AccountObserver{}
}
