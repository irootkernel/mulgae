package reviewrun

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/providercli"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	testZCodeExecutable                = "/Applications/ZCode.app/Contents/MacOS/ZCode"
	testZCodeLauncher                  = "/Applications/ZCode.app/Contents/Resources/glm/zcode.cjs"
	testZCodeProviderConfig            = "/Applications/ZCode.app/Contents/Resources/config/provider/zcode-builtin.json"
	testZCodeProviderConfigSHA256      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testZCodeApplicationMetadata       = "/Applications/ZCode.app/Contents/Info.plist"
	testZCodeApplicationMetadataSHA256 = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func testZCodeCandidateProfile(t *testing.T) DiscoveredProviderProfile {
	t.Helper()
	companion := authorityTestZCodeCompanion(t, "0.2.0")
	return DiscoveredProviderProfile{
		family: FamilyZCode, executable: companion.Executable, launcher: companion.Executable,
		argv: []string{companion.Executable}, sha256: companion.ExecutableSHA256, launcherSHA256: companion.ExecutableSHA256,
		applicationVersion: companion.AppVersion, applicationVersionClassification: VersionGreen,
		zcodeCompanion: companion, reason: "unqualified_discovery",
	}
}

func TestLiveCandidatesIsolateMissingExecutable(t *testing.T) {
	ctx := t.Context()
	selection, err := NewRunSelection([]domain.Role{domain.RoleLogic, domain.RoleSecurity}, nil)
	if err != nil {
		t.Fatal(err)
	}
	execution := authorityLiveExecution(t)
	source, err := NewProductionQualifiedRunCandidateSource(providercli.RuntimeBuilder{}, []DiscoveredProviderProfile{
		testZCodeCandidateProfile(t), discoveredProviderProfile(FamilyGrok, ports.ExecutableObservation{}),
	})
	if err != nil {
		t.Fatal(err)
	}
	candidates, err := source.NewLiveQualifiedRunCandidates(execution.Target(), selection)
	if err != nil {
		t.Fatal(err)
	}
	const healthy = "zcode-logic"
	var registry *qualifierRegistry
	for _, candidate := range candidates {
		if candidate.instance() == healthy {
			registry = guardRegistry(t, healthy, candidate.Definition.RuntimeSafetyPolicyIdentity())
		}
	}
	if registry == nil {
		t.Fatal("healthy candidate lost")
	}
	observed := errors.New("healthy registry observed an invocation")
	registries := &sharedZCodeExecutionRegistryFactory{registries: map[string]*sharedZCodeExecutionRegistry{
		healthy: {qualifierRegistry: registry, observe: func(_ context.Context, invocation ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
			if invocation.Role() != domain.RoleLogic {
				return ports.ProviderExecutionObservation{}, errors.New("unexpected healthy-provider role")
			}
			return ports.ProviderExecutionObservation{}, observed
		}},
	}}
	now := time.Now().UTC()
	factory, err := NewQualifiedRunFactory(CurrentQualifierFunc(func(_ context.Context, request CurrentQualificationRequest) (CurrentQualificationResult, error) {
		return syntheticFamilyQualificationResult(t, request, now), nil
	}), registries, qualifierClock{now: now})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := NewRunAuthorityAdapter(factory, authorityCandidateSource{candidates: candidates},
		plannerTestCanonicalPolicy(t, []Family{FamilyZCode, FamilyGrok}),
		BuildIdentity{Product: "mulgae", Version: "1.0.0", Module: "github.com/irootkernel/mulgae", VCSRevision: "abc123"})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := adapter.NewQualifiedLiveRun(ctx, execution, selection)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := authority.DrainTerminal(ctx); err != nil {
			t.Error(err)
		}
	}()
	blocks := authority.(*runAuthority).QualificationBlocks()
	want := domain.RoleFailure{Role: domain.RoleSecurity, ProviderInstance: "grok-security", ProviderFamily: "grok",
		Stage: domain.FailureStageQualification, Class: domain.FailureProviderUnavailable, ReasonCode: "provider_unavailable"}
	if len(blocks) != 1 || qualificationTerminalFailures(blocks)[0].RoleFailure() != want {
		t.Fatalf("unexpected qualification blocks: %#v", blocks)
	}
	packet, err := ports.NewProviderPacketFromBytes([]byte("review packet"))
	if err != nil {
		t.Fatal(err)
	}
	attempt, _ := domain.ParseAttemptID("a_019f596a-cf80-7c67-b265-f37053d51ccf")
	invocation, err := ports.NewProviderInvocationWithPacket(domain.RoleLogic, healthy, attempt, ports.ProviderInvocationInitial, packet,
		"i_019f596a-cf80-7c67-b265-f37053d51ccd", "019f596a-cf80-7c67-b265-f37053d51cce")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.Provider().Observe(ctx, invocation); !errors.Is(err, observed) {
		t.Fatalf("healthy role did not dispatch: %v", err)
	}
}
func TestProductionCandidateTemplatesAreCanonicalAndBounded(t *testing.T) {
	templates, err := trustedProductionCandidateTemplates(providercli.RuntimeBuilder{})
	if err != nil {
		t.Fatal(err)
	}
	if err := validateProductionCandidateTemplates(templates); err != nil {
		t.Fatal(err)
	}
	offset := 0
	for _, family := range Families() {
		for _, role := range productionRolesForFamily(family) {
			template := templates[offset]
			offset++
			wantInstance := string(family) + "-" + string(role)
			if template.family != family || template.instance != wantInstance || template.profileID != wantInstance || !reflect.DeepEqual(template.supportedRoles, []domain.Role{role}) {
				t.Fatalf("template %s/%s = %#v", family, role, template)
			}
			if template.limits.Timeout() != productionDefaultProviderTimeout {
				t.Fatalf("%s template timeout = %s, want %s", family, template.limits.Timeout(), productionDefaultProviderTimeout)
			}
		}
	}
}

func TestProductionCandidateTemplatesBindDistinctFamilyTimeoutsToLimitsAndRuntimeDefinitions(t *testing.T) {
	profiles := []DiscoveredProviderProfile{
		testZCodeCandidateProfile(t),
		{family: FamilyGrok, executable: "/private/bin/grok", launcher: "/private/bin/grok", argv: []string{"/private/bin/grok"}, sha256: "grok-sha", launcherSHA256: "grok-sha", reason: "unqualified_discovery"},
	}
	identities := map[Family]string{FamilyZCode: "zcode-policy", FamilyGrok: "grok-policy"}
	timeouts := map[Family]time.Duration{FamilyZCode: 30 * time.Minute, FamilyGrok: 25 * time.Minute}
	source, err := NewProductionQualifiedRunCandidateSourceWithPolicyIdentitiesAndProviderSettingsAndTimeouts(
		providercli.RuntimeBuilder{}, profiles, identities, "", "", "", "", timeouts,
	)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := NewRunSelection(domain.FixedRoleOrder(), nil)
	if err != nil {
		t.Fatal(err)
	}
	candidates, err := source.NewLiveQualifiedRunCandidates(authorityLiveExecution(t).Target(), selection)
	if err != nil {
		t.Fatal(err)
	}
	wantCandidateCount := productionTemplateCount()
	if len(candidates) != wantCandidateCount {
		t.Fatalf("candidate count = %d, want %d", len(candidates), wantCandidateCount)
	}
	for _, candidate := range candidates {
		family := Family(candidate.Definition.Family())
		want := timeouts[family]
		if got := candidate.Limits.Timeout(); got != want {
			t.Errorf("%s candidate timeout = %s, want %s", family, got, want)
		}
		if got := candidate.Definition.Timeout(); got != want {
			t.Errorf("%s runtime definition timeout = %s, want %s", family, got, want)
		}
	}
}

func TestProductionProviderTimeoutsRequireExactBoundedFamilyCoverage(t *testing.T) {
	valid := map[Family]time.Duration{FamilyZCode: 30 * time.Minute, FamilyGrok: 25 * time.Minute}
	if err := validateProductionProviderTimeouts(valid); err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string]map[Family]time.Duration{
		"missing":       {FamilyZCode: time.Minute},
		"unknown":       {FamilyZCode: time.Minute, FamilyGrok: time.Minute, Family("other"): time.Minute},
		"zero":          {FamilyZCode: 0, FamilyGrok: time.Minute},
		"below minimum": {FamilyZCode: time.Minute - time.Second, FamilyGrok: time.Minute},
		"above maximum": {FamilyZCode: 60*time.Minute + time.Second, FamilyGrok: time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateProductionProviderTimeouts(invalid); err == nil {
				t.Fatal("invalid provider timeout policy was accepted")
			}
		})
	}
}

func TestProductionCandidatesShardZCodeRolesAcrossSevenInstances(t *testing.T) {
	profile := testZCodeCandidateProfile(t)
	profiles := []DiscoveredProviderProfile{profile}
	source, err := NewProductionQualifiedRunCandidateSource(providercli.RuntimeBuilder{}, profiles)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := NewRunSelection(domain.FixedRoleOrder(), nil)
	if err != nil {
		t.Fatal(err)
	}
	candidates, err := source.NewLiveQualifiedRunCandidates(authorityLiveExecution(t).Target(), selection)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 7 {
		t.Fatalf("ZCode candidate count = %d, want 7", len(candidates))
	}
	want := map[string][]domain.Role{
		"zcode-logic": {domain.RoleLogic}, "zcode-security": {domain.RoleSecurity},
		"zcode-maintainability": {domain.RoleMaintainability}, "zcode-product": {domain.RoleProduct},
		"zcode-documentation": {domain.RoleDocumentation}, "zcode-testing": {domain.RoleTesting},
		"zcode-artist": {domain.RoleArtist},
	}
	for _, candidate := range candidates {
		instance := candidate.Definition.Instance()
		if !reflect.DeepEqual(candidate.SupportedRoles, want[instance]) || candidate.Definition.Executable() != profile.Executable() || candidate.Definition.Launcher() != profile.Executable() {
			t.Fatalf("ZCode candidate %s = roles %v definition %#v", instance, candidate.SupportedRoles, candidate.Definition)
		}
		if candidate.Limits.Timeout() != productionDefaultProviderTimeout || candidate.Definition.Timeout() != productionDefaultProviderTimeout {
			t.Fatalf("ZCode candidate %s default timeouts = %s/%s, want %s", instance, candidate.Limits.Timeout(), candidate.Definition.Timeout(), productionDefaultProviderTimeout)
		}
	}
}
func TestProductionCandidatesUseInjectedPolicyIdentitiesWithClosedCoverage(t *testing.T) {
	profiles := []DiscoveredProviderProfile{
		testZCodeCandidateProfile(t),
		{family: FamilyGrok, executable: "/private/bin/grok", launcher: "/private/bin/grok", argv: []string{"/private/bin/grok"}, sha256: "grok-sha", launcherSHA256: "grok-sha", reason: "unqualified_discovery"},
	}
	identities := map[Family]string{
		FamilyZCode: "zcode-policy",
		FamilyGrok:  "grok-policy",
	}
	source, err := NewProductionQualifiedRunCandidateSourceWithPolicyIdentities(providercli.RuntimeBuilder{}, profiles, identities)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := NewRunSelection([]domain.Role{domain.RoleLogic}, nil)
	if err != nil {
		t.Fatal(err)
	}
	candidates, err := source.NewLiveQualifiedRunCandidates(authorityLiveExecution(t).Target(), selection)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range candidates {
		family := Family(candidate.Definition.Family())
		if got, want := candidate.Definition.RuntimeSafetyPolicyIdentity(), identities[family]; got != want {
			t.Fatalf("%s policy identity = %q, want %q", family, got, want)
		}
	}

	for name, invalid := range map[string]map[Family]string{
		"missing": {
			FamilyZCode: "zcode-policy",
		},
		"empty": {
			FamilyZCode: "zcode-policy", FamilyGrok: "",
		},
		"unknown": {
			FamilyZCode: "zcode-policy", FamilyGrok: "grok-policy", Family("other"): "other-policy",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewProductionQualifiedRunCandidateSourceWithPolicyIdentities(providercli.RuntimeBuilder{}, profiles, invalid); err == nil {
				t.Fatal("invalid policy coverage was accepted")
			}
		})
	}
}

func TestProductionCandidatesBindConfiguredGrokRuntimeSettings(t *testing.T) {
	profiles := []DiscoveredProviderProfile{{
		family: FamilyGrok, executable: "/private/bin/grok", launcher: "/private/bin/grok",
		argv: []string{"/private/bin/grok"}, sha256: "grok-sha", launcherSHA256: "grok-sha", reason: "unqualified_discovery",
	}}
	identities := map[Family]string{FamilyZCode: "zcode-policy", FamilyGrok: "grok-policy"}
	timeouts := map[Family]time.Duration{FamilyZCode: 15 * time.Minute, FamilyGrok: 20 * time.Minute}
	source, err := NewProductionQualifiedRunCandidateSourceWithPolicyIdentitiesAndProviderSettingsAndTimeouts(
		providercli.RuntimeBuilder{}, profiles, identities, "", "", "grok-4.5", "low", timeouts,
	)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := NewRunSelection([]domain.Role{domain.RoleLogic}, nil)
	if err != nil {
		t.Fatal(err)
	}
	candidates, err := source.NewLiveQualifiedRunCandidates(authorityLiveExecution(t).Target(), selection)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 {
		t.Fatalf("configured Grok settings were not bound: %#v", candidates)
	}
	definition, ok := candidates[0].Definition.(providercli.RuntimeDefinition)
	if !ok || definition.GrokModel() != "grok-4.5" || definition.GrokReasoningEffort() != "low" || definition.GrokSettingsIdentity() == "" {
		t.Fatalf("configured Grok settings were not bound: %#v", candidates)
	}
}

func TestCanonicalSelectedRolesUsesFixedOrderAndLogicBasePriority(t *testing.T) {
	roles := canonicalSelectedRoles([]domain.Role{domain.RoleTesting, domain.RoleLogic, domain.RoleSecurity})
	want := []domain.Role{domain.RoleLogic, domain.RoleSecurity, domain.RoleTesting}
	if !reflect.DeepEqual(roles, want) {
		t.Fatalf("roles = %v, want %v", roles, want)
	}
}

func TestValidateStartupProfilesRejectsMalformedAndCopiesArgv(t *testing.T) {
	profile := DiscoveredProviderProfile{
		family: FamilyGrok, executable: "/private/bin/grok", launcher: "/private/bin/grok",
		argv: []string{"/private/bin/grok"}, sha256: "sha", launcherSHA256: "sha", reason: "unqualified_discovery",
	}
	if err := validateStartupProfiles([]DiscoveredProviderProfile{profile}); err != nil {
		t.Fatal(err)
	}
	profiles := []DiscoveredProviderProfile{profile}
	identities := map[Family]string{FamilyZCode: "zcode-policy", FamilyGrok: "grok-policy"}
	timeouts := map[Family]time.Duration{FamilyZCode: time.Minute, FamilyGrok: 25 * time.Minute}
	source, err := NewProductionQualifiedRunCandidateSourceWithPolicyIdentitiesAndProviderSettingsAndTimeouts(
		providercli.RuntimeBuilder{}, profiles, identities, "", "", "", "", timeouts,
	)
	if err != nil {
		t.Fatal(err)
	}
	profile.argv[0] = "tampered"
	profiles[0] = DiscoveredProviderProfile{}
	identities[FamilyGrok] = "mutated"
	timeouts[FamilyGrok] = time.Minute
	selection, err := NewRunSelection([]domain.Role{domain.RoleLogic}, nil)
	if err != nil {
		t.Fatal(err)
	}
	target := authorityLiveExecution(t).Target()
	for range 2 {
		candidates, err := source.NewLiveQualifiedRunCandidates(target, selection)
		if err != nil || len(candidates) != 1 {
			t.Fatalf("construct candidate from owned inputs: %v, %v", candidates, err)
		}
		candidate := candidates[0]
		if candidate.Definition.Executable() != "/private/bin/grok" ||
			candidate.Definition.RuntimeSafetyPolicyIdentity() != "grok-policy" ||
			candidate.Definition.Timeout() != 25*time.Minute || candidate.Limits.Timeout() != 25*time.Minute {
			t.Fatalf("candidate lost owned identity or limits: %+v", candidate)
		}
		argv := candidate.Profile.Argv()
		if !reflect.DeepEqual(argv, []string{"/private/bin/grok"}) {
			t.Fatalf("candidate retained caller argv: %v", argv)
		}
		argv[0] = "mutated return"
		if candidate.Profile.Argv()[0] != "/private/bin/grok" {
			t.Fatal("candidate exposed its private argv")
		}
	}
	profile.reason = "tampered"
	if err := validateStartupProfiles([]DiscoveredProviderProfile{profile}); err == nil {
		t.Fatal("tampered profile was accepted")
	}
	zcodeBelowMinimum := testZCodeCandidateProfile(t)
	zcodeBelowMinimum.applicationVersion = "3.18.1"
	zcodeBelowMinimum.zcodeCompanion.AppVersion = zcodeBelowMinimum.applicationVersion
	zcodeBelowMinimum.zcodeCompanion.DesktopBelowMinimum = true
	zcodeBelowMinimum.applicationVersionClassification = VersionRed
	if err := validateStartupProfiles([]DiscoveredProviderProfile{zcodeBelowMinimum}); err != nil {
		t.Fatalf("below-minimum desktop profile did not reach qualification: %v", err)
	}
	partialZCode := DiscoveredProviderProfile{family: FamilyZCode, reason: "herdr_zcode_missing"}
	if _, err := NewProductionQualifiedRunCandidateSource(providercli.RuntimeBuilder{}, []DiscoveredProviderProfile{partialZCode, {
		family: FamilyGrok, executable: "/private/bin/grok", launcher: "/private/bin/grok",
		argv: []string{"/private/bin/grok"}, sha256: "grok-sha", launcherSHA256: "grok-sha", reason: "unqualified_discovery",
	}}); err != nil {
		t.Fatalf("partial ZCode bundle blocked another usable provider: %v", err)
	}
}
func TestProductionCandidatesBindCurrentProfilesAndLiveSource(t *testing.T) {
	profiles := []DiscoveredProviderProfile{
		testZCodeCandidateProfile(t),
		{family: FamilyGrok, executable: "/private/bin/grok", launcher: "/private/bin/grok", argv: []string{"/private/bin/grok"}, sha256: "grok-sha", launcherSHA256: "grok-sha", reason: "unqualified_discovery"},
	}
	source, err := NewProductionQualifiedRunCandidateSource(providercli.RuntimeBuilder{}, profiles)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := NewRunSelection([]domain.Role{domain.RoleTesting, domain.RoleSecurity}, nil)
	if err != nil {
		t.Fatal(err)
	}
	target := authorityLiveExecution(t).Target()
	identity, err := evidence.NewLiveSourceIdentity(target)
	if err != nil {
		t.Fatal(err)
	}
	candidates, err := source.NewLiveQualifiedRunCandidates(target, selection)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 4 {
		t.Fatalf("candidate count = %d, want 4", len(candidates))
	}
	wantRoles := map[string][]domain.Role{
		"zcode-security": {domain.RoleSecurity}, "zcode-testing": {domain.RoleTesting},
		"grok-security": {domain.RoleSecurity}, "grok-testing": {domain.RoleTesting},
	}
	for _, candidate := range candidates {
		if candidate.Definition.Version() != "" || candidate.ExecutionTargetIdentity != identity.SHA256() {
			t.Fatalf("candidate = %#v", candidate)
		}
		want := wantRoles[candidate.Definition.Instance()]
		if !reflect.DeepEqual(candidate.SupportedRoles, want) || candidate.BaseRole != want[0] {
			t.Fatalf("candidate roles/base = %v/%q", candidate.SupportedRoles, candidate.BaseRole)
		}
		if Family(candidate.Definition.Family()) == FamilyZCode {
			if candidate.Definition.ProfileGeneration() == productionProfileGeneration || !strings.HasPrefix(candidate.Definition.ProfileGeneration(), zcodeProductionProfileGeneration+":") {
				t.Fatalf("ZCode profile generation did not bind companion package: %q", candidate.Definition.ProfileGeneration())
			}
		} else {
			if candidate.Definition.ProfileGeneration() != productionProfileGeneration {
				t.Fatalf("%s profile generation = %q, want unchanged %q", candidate.Definition.Family(), candidate.Definition.ProfileGeneration(), productionProfileGeneration)
			}
		}
	}
}
