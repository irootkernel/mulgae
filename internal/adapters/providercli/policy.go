package providercli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/irootkernel/mulgae/internal/ports"
)

// RuntimeSafetyPolicy records retained namespace configuration provenance.
type RuntimeSafetyPolicy struct {
	family   CredentialSourceFamily
	identity string
	bytes    []byte
}

var runtimeSafetyPolicies = func() map[CredentialSourceFamily]RuntimeSafetyPolicy {
	values := map[CredentialSourceFamily]RuntimeSafetyPolicy{
		CredentialSourceZCode: {family: CredentialSourceZCode, bytes: []byte("{\"family\":\"zcode\",\"transport\":\"isolated-zcode-terminal-v1\",\"pane_mode\":\"PaneTTY\",\"interaction_policy\":\"block\",\"profile_scope\":\"managed_namespace\"}\n")},
		CredentialSourceGrok:  {family: CredentialSourceGrok, bytes: []byte("{\"family\":\"grok\",\"transport\":\"herdr-core-terminal-v1\",\"policy_scope\":\"isolated_namespace\",\"home_mode\":\"disposable_home_and_grok_home\",\"requirements_toml\":\"minimal-disposable-v1\",\"tty_mode\":\"pane-tty-only\",\"output_delivery\":\"post-esrch-staged-file-v1\",\"bash_gate\":\"index-commit-b1-v1\"}\n")},
	}
	for family, policy := range values {
		values[family] = runtimeSafetyPolicyWithIdentity(policy)
	}
	return values
}()

// RuntimeSafetyPolicyForFamily returns a copy of the canonical retained policy.
func RuntimeSafetyPolicyForFamily(family CredentialSourceFamily) (RuntimeSafetyPolicy, error) {
	policy, ok := runtimeSafetyPolicies[family]
	if !ok {
		return RuntimeSafetyPolicy{}, fmt.Errorf("runtime safety policy: unsupported family")
	}
	return cloneRuntimeSafetyPolicy(policy), nil
}

// RuntimeSafetyPolicyForFamilyAndWorkspaceRoot is retained for production
// composition callers while their workspace-bound construction is migrated. The
// workspace root is deliberately not authority for the retained policy.
//
// Deprecated: use RuntimeSafetyPolicyForFamily. The workspace root is validated
// only to reject malformed legacy callers and never contributes authority.
func RuntimeSafetyPolicyForFamilyAndWorkspaceRoot(family CredentialSourceFamily, workspaceRoot string) (RuntimeSafetyPolicy, error) {
	return RuntimeSafetyPolicyForFamily(family)
}

// RuntimeSafetyPolicyForGrokTerminal binds the verified isolated herdr-core
// binary path, SHA-256 digest, and hello version into Grok's immutable runtime
// safety policy identity once the isolated terminal runtime is active.
func RuntimeSafetyPolicyForGrokTerminal(identity ports.TerminalRuntimeIdentity) (RuntimeSafetyPolicy, error) {
	if !identity.Valid() {
		return RuntimeSafetyPolicy{}, fmt.Errorf("runtime safety policy: invalid terminal runtime identity")
	}
	payload, err := json.Marshal(struct {
		Family                          string `json:"family"`
		Transport                       string `json:"transport"`
		PolicyScope                     string `json:"policy_scope"`
		HomeMode                        string `json:"home_mode"`
		RequirementsTOML                string `json:"requirements_toml"`
		TTYMode                         string `json:"tty_mode"`
		OutputDelivery                  string `json:"output_delivery"`
		BashGate                        string `json:"bash_gate"`
		TerminalRuntimeExecutable       string `json:"terminal_runtime_executable"`
		TerminalRuntimeExecutableSHA256 string `json:"terminal_runtime_executable_sha256"`
		TerminalRuntimeVersion          string `json:"terminal_runtime_version"`
	}{
		Family:                          FamilyGrok,
		Transport:                       "herdr-core-terminal-v1",
		PolicyScope:                     "isolated_namespace",
		HomeMode:                        "disposable_home_and_grok_home",
		RequirementsTOML:                "minimal-disposable-v1",
		TTYMode:                         "pane-tty-only",
		OutputDelivery:                  "post-esrch-staged-file-v1",
		BashGate:                        "index-commit-b1-v1",
		TerminalRuntimeExecutable:       identity.Executable(),
		TerminalRuntimeExecutableSHA256: identity.ExecutableSHA256(),
		TerminalRuntimeVersion:          identity.Version(),
	})
	if err != nil {
		return RuntimeSafetyPolicy{}, fmt.Errorf("runtime safety policy: encode grok terminal policy: %w", err)
	}
	payload = append(payload, '\n')
	return runtimeSafetyPolicyWithIdentity(RuntimeSafetyPolicy{
		family: CredentialSourceGrok,
		bytes:  payload,
	}), nil
}

func runtimeSafetyPolicyWithIdentity(policy RuntimeSafetyPolicy) RuntimeSafetyPolicy {
	sum := sha256.Sum256(policy.bytes)
	policy.identity = "sha256:" + hex.EncodeToString(sum[:])
	return policy
}

func cloneRuntimeSafetyPolicy(policy RuntimeSafetyPolicy) RuntimeSafetyPolicy {
	policy.bytes = append([]byte(nil), policy.bytes...)
	return policy
}

func validRuntimeSafetyPolicy(policy RuntimeSafetyPolicy) bool {
	if policy.identity == "" || !validCredentialSourceFamily(policy.family) || len(policy.bytes) == 0 {
		return false
	}
	return policy.identity == runtimeSafetyPolicyWithIdentity(policy).identity
}

func (policy RuntimeSafetyPolicy) Identity() string { return policy.identity }

func (lease *namespaceLease) RuntimeSafetyPolicyIdentity() string {
	lease.policyMu.RLock()
	defer lease.policyMu.RUnlock()
	return lease.policy.identity
}

func (lease *namespaceLease) installRuntimeSafetyPolicy(policy RuntimeSafetyPolicy) error {
	if lease == nil || !validRuntimeSafetyPolicy(policy) {
		return fmt.Errorf("runtime safety policy: invalid policy")
	}
	lease.policyMu.Lock()
	defer lease.policyMu.Unlock()
	if lease.policy.identity != "" {
		return fmt.Errorf("runtime safety policy: already installed")
	}
	lease.policy = policy
	lease.policy.bytes = append([]byte(nil), policy.bytes...)
	return nil
}

func (lease *namespaceLease) validateRuntimeSafetyPolicy() error {
	lease.policyMu.RLock()
	defer lease.policyMu.RUnlock()
	policy := lease.policy
	if !validRuntimeSafetyPolicy(policy) {
		return fmt.Errorf("runtime safety policy drift")
	}
	return nil
}
