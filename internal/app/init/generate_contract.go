//go:build ignore

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	appinit "github.com/irootkernel/mulgae/internal/app/init"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func main() {
	if err := generate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate() error {
	root, err := repositoryRoot()
	if err != nil {
		return err
	}
	specs := appinit.MutationOutcomeSpecs()
	if err := validateSpecs(specs); err != nil {
		return err
	}
	golden, err := json.MarshalIndent(specs, "", "  ")
	if err != nil {
		return err
	}
	golden = append(golden, '\n')
	return writeIfChanged(filepath.Join(root, "internal", "app", "init", "testdata", "mutation-outcomes.v1.json"), golden)
}

func repositoryRoot() (string, error) {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("init contract generator: caller unavailable")
	}
	root, err := filepath.Abs(filepath.Join(filepath.Dir(filename), "..", "..", ".."))
	if err != nil {
		return "", err
	}
	return root, nil
}

func validateSpecs(specs []appinit.MutationOutcomeSpec) error {
	seen := make(map[string]struct{}, len(specs))
	successes, deliveryFailures := 0, 0
	for _, spec := range specs {
		key := strings.Join([]string{spec.Kind, spec.WriteState, string(spec.Destination), string(spec.Class), spec.Code}, "\x00")
		if _, ok := seen[key]; ok {
			return fmt.Errorf("init contract generator: duplicate outcome %q", key)
		}
		seen[key] = struct{}{}
		if spec.Code == "" {
			if !spec.Committed || spec.Class != "" || spec.Message != "" || spec.Retryable || spec.DeliveryOnly {
				return fmt.Errorf("init contract generator: invalid successful outcome %q", key)
			}
			successes++
			continue
		}
		if spec.Class == "" || spec.Message == "" {
			return fmt.Errorf("init contract generator: incomplete failure outcome %q", key)
		}
		if spec.Committed != spec.DeliveryOnly {
			return fmt.Errorf("init contract generator: invalid committed failure outcome %q", key)
		}
		if spec.DeliveryOnly && (spec.Kind != "initialized" || spec.WriteState != "committed" || spec.Destination != ports.ConfigDestinationPresent || spec.Code != "init_result_delivery_failed" || spec.Class != domain.FailureArtifact || spec.Message != "The init result could not be delivered after commit." || !spec.Retryable) {
			return fmt.Errorf("init contract generator: invalid delivery outcome %q", key)
		}
		if spec.DeliveryOnly {
			deliveryFailures++
		}
	}
	if successes != 1 || deliveryFailures != 1 {
		return fmt.Errorf("init contract generator: success/delivery cardinality = %d/%d, want 1/1", successes, deliveryFailures)
	}
	for _, state := range []string{"committed", "existing_untouched", "not_committed", "project_committed_local_missing", "private_dir_created_unconfirmed", "private_dir_existing_unconfirmed", "installed_unconfirmed"} {
		found := false
		for _, spec := range specs {
			found = found || spec.WriteState == state
		}
		if !found {
			return fmt.Errorf("init contract generator: missing state %q", state)
		}
	}
	return nil
}

func writeIfChanged(filename string, data []byte) error {
	current, err := os.ReadFile(filename)
	if err == nil && bytes.Equal(current, data) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0o755); err != nil {
		return err
	}
	return os.WriteFile(filename, data, 0o644)
}
