# 4. The merge rule is Rego, with a parity-tested Python mirror

Status: accepted

## Context

Security teams want to read and change the rule that blocks merges without reading orchestration code. They also want it testable on its own. At the same time the demo has to run on machines and hosts (Streamlit Community Cloud) where the OPA binary is not installed.

## Decision

The verdict, the check-run conclusion and the reasons come from `sparring/policy/rego/gate.rego`, evaluated by OPA when it is available. `BuiltinPolicy` is a line-for-line Python mirror with identical reason strings. A parity test evaluates both over every combination of the policy inputs (640 documents) whenever OPA is installed, and `opa test` runs the Rego unit tests.

## Consequences

- The rule is reviewable data with its own tests and a version (`policy_version`) that is recorded in every verdict and attestation.
- Repos tune behavior through `.sparring.toml` (fail open or closed, auto-commit, require the ratchet) without code changes.
- Two implementations must stay in sync; the parity test is what makes that safe.
