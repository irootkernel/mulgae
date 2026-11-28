//go:build darwin && arm64

package environment

import (
	"context"
	"errors"
	"path/filepath"
	"slices"

	"github.com/irootkernel/mulgae/internal/adapters/herdr"
	"github.com/irootkernel/mulgae/internal/ports"
)

var (
	_ ports.ZCodeCompanionObserver = (*Inspector)(nil)
	_ ports.ZCodeCompanionObserver = (*FrozenInspector)(nil)
)

func (*Inspector) ObserveZCodeCompanion(ctx context.Context, bundle string, excluded ...string) (ports.ZCodeCompanionObservation, error) {
	return observeZCodeCompanion(ctx, bundle, excluded, nil)
}

func (inspector *FrozenInspector) ObserveZCodeCompanion(ctx context.Context, bundle string, excluded ...string) (ports.ZCodeCompanionObservation, error) {
	if inspector == nil || inspector.environment == nil || inspector.environment.pathErr != nil {
		return ports.ZCodeCompanionObservation{}, identitySecurity("frozen companion search authority unavailable")
	}
	search := &frozenCompanionSearch{environment: inspector.environment, verifyBundle: inspector.verifyZCodeBundle}
	if root := inspector.environment.project.path; root != "" {
		excluded = append(slices.Clone(excluded), root)
	}
	if err := search.verify(); err != nil {
		return ports.ZCodeCompanionObservation{}, err
	}
	observed, err := observeZCodeCompanion(ctx, bundle, excluded, search)
	if errors.Is(err, ports.ErrProviderDiscoveryDrainUnverified) {
		return observed, err
	}
	if verifyErr := search.verify(); verifyErr != nil {
		return ports.ZCodeCompanionObservation{}, verifyErr
	}
	return observed, err
}

type frozenCompanionSearch struct {
	environment  *BootstrapEnvironment
	candidate    string
	walk         startupPathWalk
	verifyBundle func(string, ...string) error
}

func (search *frozenCompanionSearch) resolve(options herdr.ResolveOptions) (herdr.ZCodePackage, error) {
	dirs := make([]string, 0, len(search.environment.pathEntries))
	entries := make(map[string]frozenPathEntry, len(search.environment.pathEntries))
	for _, entry := range search.environment.pathEntries {
		dirs = append(dirs, entry.path)
		entries[entry.path] = entry
	}
	return herdr.ResolveFrozenZCodePackage(options, dirs, func(candidate string) (herdr.FrozenZCodeLauncher, error) {
		entry := entries[filepath.Dir(candidate)]
		if err := search.environment.revalidatePathEntry(entry); err != nil {
			return herdr.FrozenZCodeLauncher{}, err
		}
		observed, err := search.observe(candidate, entry)
		if err != nil {
			return herdr.FrozenZCodeLauncher{}, err
		}
		if err := search.environment.revalidatePathEntry(entry); err != nil {
			return herdr.FrozenZCodeLauncher{}, err
		}
		return observed, nil
	})
}

func (search *frozenCompanionSearch) observe(candidate string, entry frozenPathEntry) (herdr.FrozenZCodeLauncher, error) {
	walk, err := resolveStartupPath(candidate, search.environment.project, false, startupPathLookup{parent: &entry})
	if err != nil || walk.absence != 0 {
		return herdr.FrozenZCodeLauncher{}, err
	}
	search.candidate, search.walk = candidate, walk
	return herdr.FrozenZCodeLauncher{Path: walk.path, Device: walk.identity.device, Inode: walk.identity.inode}, nil
}

func (search *frozenCompanionSearch) verify() error {
	for _, entry := range search.environment.pathEntries {
		if err := search.environment.revalidatePathEntry(entry); err != nil {
			return identitySecurity("frozen companion search authority changed")
		}
	}
	if search.candidate != "" {
		return search.walk.verify(search.candidate, search.environment.project, false)
	}
	return nil
}

func observeZCodeCompanion(ctx context.Context, bundle string, excluded []string, search *frozenCompanionSearch) (ports.ZCodeCompanionObservation, error) {
	if ctx == nil {
		return ports.ZCodeCompanionObservation{}, identityUnavailable("missing companion observation context")
	}
	if err := ctx.Err(); err != nil {
		return ports.ZCodeCompanionObservation{}, err
	}
	installed, err := InstalledUser()
	if err != nil || installed == nil {
		return ports.ZCodeCompanionObservation{}, identityUnavailable("installed user indiscoverable")
	}
	options := herdr.DefaultZCodeResolveOptions(installed.HomeDir, excluded...)
	resolve := herdr.ResolveZCodePackage
	if search != nil {
		resolve = search.resolve
	}
	pkg, err := resolve(options)
	if search != nil {
		if verifyErr := search.verify(); verifyErr != nil {
			return ports.ZCodeCompanionObservation{}, verifyErr
		}
	}
	if errors.Is(err, herdr.ErrExecutableNotFound) {
		return ports.ZCodeCompanionObservation{}, nil
	}
	if err != nil {
		return ports.ZCodeCompanionObservation{}, identitySecurity("unsafe herdr-zcode package")
	}
	observed := ports.ZCodeCompanionObservation{
		Executable: pkg.Launcher.Path, ExecutableSHA256: pkg.Launcher.SHA256, PackageSHA256: pkg.PackageSHA256,
		BundleOverride: bundle,
	}
	verifyBundle := herdr.VerifyZCodeAppBundle
	if search != nil && search.verifyBundle != nil {
		verifyBundle = search.verifyBundle
	}
	if err := verifyBundle(bundle, excluded...); err != nil {
		if errors.Is(err, herdr.ErrUnsafeExecutable) {
			return ports.ZCodeCompanionObservation{}, identitySecurity("unsafe configured ZCode bundle")
		}
		return observed, identityUnavailable("ZCode bundle unavailable")
	}
	if search != nil {
		if err := search.verify(); err != nil {
			return ports.ZCodeCompanionObservation{}, err
		}
	}
	desktop, err := herdr.ObserveZCodeCompanion(ctx, pkg, bundle)
	observed.Version = desktop.Version
	if err != nil {
		return classifyZCodeCompanionObservationError(ctx, observed, err)
	}
	observed.AppVersion, observed.AppBundle = desktop.AppVersion, desktop.AppBundle
	observed.MinimumAppVersion, observed.DesktopBelowMinimum = desktop.MinimumVersion, desktop.BelowMinimum
	return observed, nil
}

func classifyZCodeCompanionObservationError(ctx context.Context, observed ports.ZCodeCompanionObservation, err error) (ports.ZCodeCompanionObservation, error) {
	if errors.Is(err, herdr.ErrZCodeCompanionTeardown) {
		return ports.ZCodeCompanionObservation{}, errors.Join(ports.ErrProviderDiscoveryDrainUnverified, err)
	}
	if ctx.Err() != nil {
		return ports.ZCodeCompanionObservation{}, ctx.Err()
	}
	if errors.Is(err, herdr.ErrUnsafeExecutable) {
		return ports.ZCodeCompanionObservation{}, identitySecurity("herdr-zcode package changed")
	}
	return observed, identityUnavailable("herdr-zcode or Desktop diagnostic failed")
}
