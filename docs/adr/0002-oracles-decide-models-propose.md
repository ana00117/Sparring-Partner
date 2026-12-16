# 2. Deterministic oracles decide; models only propose

Status: accepted

## Context

Language models are good at proposing attacks and patches and bad at being the judge of their own success. A gate that blocks merges on a model's opinion would produce false positives that teams learn to ignore, and a prompt-injected model could talk the gate into a pass.

## Decision

Only deterministic oracles can confirm an exploit. The canary oracle seeds every sandbox with tokens that carry a fresh nonce and belong to one tenant, and proves a cross-tenant read when another tenant's token reaches the caller. The access-matrix oracle proves broken authorization when a route answers 2xx to a role the repo's manifest does not allow. Claude, when enabled, can only add candidate requests and candidate patches; both go through the same gateway, oracle and verifier as the deterministic agents.

## Consequences

- "Proven" means the same thing with or without a model, and the offline mode is a complete product, not a mock.
- A finding is never reported without a reproducible request and a replay script.
- Bug classes without a deterministic oracle (for example business-logic flaws) are out of scope until someone writes an oracle for them.
