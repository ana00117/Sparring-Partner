# Architecture

Sparring Partner is a merge gate. When a pull request opens, it attacks the PR's build in a sandbox, proves any exploit with a deterministic oracle, asks a blue agent for a patch, attacks the patch again with bypass variants, turns the exploit into a regression test, and lets a policy written in Rego decide the check-run conclusion. Every step is an event in a hash-chained log, and the verdict is signed.

This document covers the system context, the components, one bout end to end, the state machine, the data model, the design patterns, the security model and how it scales. The decisions behind it are in [docs/adr](adr).

## System context

```mermaid
flowchart LR
    dev["Developer or coding agent"] -->|opens PR| gh["GitHub"]
    gh -->|"pull_request webhook (HMAC signed)"| sp["Sparring Partner"]
    sp -->|"check run: success, action_required, failure, neutral"| gh
    sp -->|"PR comment: evidence, suggested patch, regression tests"| gh
    sp -.->|"optional: attack plans and patches (structured JSON)"| claude["Claude API (claude-opus-5-5)"]
    sp -.->|"optional: gate.rego evaluation"| opa["OPA"]
    reviewer["Reviewer"] -->|"reads verdict, verifies attestation"| gh
```

Without an API key the red and blue agents run deterministic strategies and fix ladders, and without OPA the gate runs a Python mirror of `gate.rego` that a parity test pins to the Rego file. The oracle, verifier, policy and audit trail never depend on a model.

## Components

```mermaid
flowchart TB
    subgraph edge["Edge"]
        webhook["Webhook ACL<br/>service/webhook.py"]
        api["FastAPI read API<br/>service/app.py"]
        ui["Streamlit UI<br/>streamlit_app.py"]
        cli["CLI<br/>cli.py"]
    end
    subgraph app["Application"]
        runner["BoutRunner<br/>queue, workers, bulkheads"]
        saga["BoutSaga<br/>orchestration and compensation"]
    end
    subgraph domain["Domain (no infrastructure imports)"]
        bout["Bout aggregate<br/>transition table and guards"]
        events["Versioned domain events"]
        ports["Ports: Scm, SandboxRuntime, LlmProvider, PolicyEngine"]
    end
    subgraph engines["Engines"]
        recon["Recon<br/>routes, diff reachability, static leads"]
        red["Red agent + strategies"]
        gateway["Tool gateway<br/>scope, identities, budget"]
        oracle["Oracle chain<br/>canary, access matrix"]
        blue["Blue agent + fix ladders"]
        verify["Verification pipeline<br/>7 steps"]
        ratchet["Ratchet<br/>exploit to pytest"]
        policy["Policy gate + DSSE attestor"]
    end
    subgraph infra["Infrastructure adapters"]
        store["EventStore<br/>SQLite, hash chain, outbox"]
        projector["Projector<br/>CQRS read model"]
        sandbox["InProcessRuntime<br/>egress guard"]
        scm["LocalScm / GitHubScm"]
        llm["LlmGateway + AnthropicProvider"]
        opaeng["OpaPolicy / BuiltinPolicy"]
    end
    webhook --> runner --> saga
    ui --> saga
    cli --> saga
    api --> projector
    saga --> bout
    saga --> recon & red & blue & verify & ratchet & policy
    red --> gateway --> sandbox
    red --> oracle
    verify --> sandbox
    verify --> oracle
    red -.-> llm
    blue -.-> llm
    policy --> opaeng
    saga --> store --> projector
    saga --> scm
```

The composition root (`sparring/container.py`) is the only place that picks adapters for the ports. The CLI, the Streamlit app, the FastAPI service and the tests all build the same container with different settings.

| Component | File | Responsibility |
|---|---|---|
| Bout aggregate | `sparring/domain/bout.py` | Validates every event against a transition table before it is stored |
| Events | `sparring/domain/events.py` | 16 versioned, immutable event types with a registry for parsing |
| Saga | `sparring/orchestrator/saga.py` | Drives recon, attack, fix rounds, ratchet and verdict; compensates on failure, timeout or cancel |
| Runner | `sparring/orchestrator/runner.py` | Queue, competing workers, per-installation bulkheads, supersede on new push |
| Recon | `sparring/recon/` | Extracts FastAPI routes, maps changed lines to reachable routes, raises static leads, ranks hypotheses |
| Red agent | `sparring/red/` | Runs strategy payloads (and Claude's plans when enabled), validates bypass variants, calibrates a control probe |
| Tool gateway | `sparring/gateway/gateway.py` | The only path to the sandbox; enforces method, path, route scope, identities, headers and budget |
| Oracles | `sparring/oracle/oracles.py` | Canary tokens (cross-tenant data) and the access matrix (role rules); the only judges of "proven" |
| Blue agent | `sparring/blue/` | Claude patches when enabled, otherwise a ladder of rule-based fixes; patch rules block risky edits |
| Verifier | `sparring/verify/pipeline.py` | Patch rules, static rescan, rebuild, replay exploit, replay variants, legitimate use, repo tests |
| Ratchet | `sparring/ratchet/` | Writes a pytest from the exploit and requires it to fail before and pass after the patch |
| Policy | `sparring/policy/` | `gate.rego` (OPA) or its mirror, PR comment rendering, DSSE/in-toto attestation with Ed25519 |
| Event store | `sparring/eventstore/` | Append-only SQLite log, SHA-256 hash chain, outbox relay, idempotent consumers, projector |
| Sandbox | `sparring/sandbox/` | Loads the target under a private module alias, ASGI transport with no sockets, audit-hook egress guard |
| SCM | `sparring/scm/` | Local scenarios for the demo; GitHub App adapter with installation tokens, retries and tarball checkout |

## One bout, end to end

```mermaid
sequenceDiagram
    autonumber
    participant GH as GitHub
    participant W as Webhook ACL
    participant R as BoutRunner
    participant S as BoutSaga
    participant RC as Recon
    participant RA as Red agent
    participant G as Tool gateway
    participant SB as Sandbox
    participant O as Oracle
    participant BA as Blue agent
    participant V as Verifier
    participant RT as Ratchet
    participant P as Policy
    participant ES as Event store

    GH->>W: pull_request (signed)
    W->>W: verify HMAC, dedupe delivery id
    W->>R: BoutRequested (queued, 202)
    R->>S: run (bulkhead per installation)
    S->>ES: BoutRequested
    S->>GH: check run in_progress
    S->>RC: diff base..head
    RC-->>S: routes, hypotheses, leads
    S->>ES: ReconCompleted
    S->>SB: boot PR head with fresh canaries
    loop each hypothesis
        RA->>G: request
        G->>SB: in-scope request only
        SB-->>RA: response
        RA->>O: judge
        O-->>RA: proof or nothing
    end
    S->>ES: AttackAttempted..., ExploitConfirmed, AttackRoundCompleted
    loop up to max_rounds per finding
        S->>BA: finding, history of rejected patches
        BA-->>S: patch
        S->>ES: PatchProposed
        S->>V: verify in a fresh sandbox
        V-->>S: steps
        S->>ES: PatchVerified or PatchRejected
    end
    S->>RT: synthesize test on vulnerable and patched trees
    RT-->>S: failed before, passed after
    S->>ES: RegressionTestSynthesized
    S->>P: evidence document
    P-->>S: verdict, conclusion, reasons
    S->>ES: VerdictIssued (signed attestation digest)
    S->>GH: complete check run, post comment
```

A finding that no patch survives is escalated, and the PR is blocked with the evidence. A PR where nothing is proven passes, and any static leads that could not be exploited are listed as advisory instead of blocking.

## Bout state machine

```mermaid
stateDiagram-v2
    [*] --> Requested: BoutRequested
    Requested --> Reconned: ReconCompleted
    Reconned --> Judged: VerdictIssued (skipped, PASS only)
    Reconned --> Attacking: SandboxReady
    Attacking --> Attacking: AttackAttempted, ExploitConfirmed
    Attacking --> Fixing: AttackRoundCompleted
    Fixing --> Verifying: PatchProposed (round n+1, n < max)
    Verifying --> Fixing: PatchVerified or PatchRejected
    Fixing --> Fixing: FindingEscalated, RegressionTestSynthesized
    Fixing --> Judged: VerdictIssued
    Requested --> Compensated: BoutCompensated
    Reconned --> Compensated: BoutCompensated
    Attacking --> Compensated: BoutCompensated
    Fixing --> Compensated: BoutCompensated
    Verifying --> Compensated: BoutCompensated
    Compensated --> Judged: VerdictIssued (INCONCLUSIVE only)
    Requested --> Cancelled: BoutCancelled
    Attacking --> Cancelled: BoutCancelled
    Fixing --> Cancelled: BoutCancelled
    Verifying --> Cancelled: BoutCancelled
    Judged --> [*]
    Cancelled --> [*]
```

Guards inside the aggregate make illegal outcomes impossible to record: a bout with findings cannot PASS, FIXED needs every finding fixed, BLOCKED needs a proven finding, rounds must be consecutive and within budget, a regression test is only accepted for a fixed finding, and a verification result must match the patch under verification. A property-based test (`tests/test_bout.py`) walks the machine with hundreds of random event sequences and checks these invariants after every step.

## Data model: event sourcing and CQRS

```mermaid
flowchart LR
    saga["BoutSaga"] -->|"append(stream, expected_version, events)"| events[("events<br/>append-only, hash chained")]
    events --> outbox[("outbox")]
    outbox -->|OutboxRelay| bus["EventBus"]
    bus -->|"IdempotentConsumer (inbox)"| projector["Projector"]
    projector --> read[("read model<br/>bout_summary, finding_view, repo_ratchet")]
    read --> api["/api/bouts, /api/ratchet"]
    events -->|verify_chain| audit["/api/audit, sparring audit"]
```

- **Write side.** Each bout is a stream. `append` takes the expected version and fails with `ConcurrencyError` if another writer got there first (optimistic concurrency, backed by `UNIQUE(stream_id, version)`).
- **Tamper evidence.** SQLite triggers abort any `UPDATE` or `DELETE` on `events`. Each row stores `hash = SHA-256(prev_hash | every stored field)`, so editing any column, or dropping the triggers and editing, breaks the chain at that row. The signed attestation includes the chain head at verdict time.
- **Transactional outbox.** The event and its outbox row are written in one transaction. The relay publishes unpublished rows in commit order, so subscribers never miss an event and never see one that was rolled back.
- **Read side.** The projector builds query tables from events and can rebuild them from scratch at any time. A test checks that a rebuild gives identical rows.
- **Contracts.** Events are versioned (`BoutRequested.v1`). A snapshot test fails if an event's schema changes without a new version, because stored events must keep parsing.

## Design patterns

| Pattern | Where | Why it is there |
|---|---|---|
| Hexagonal architecture (ports and adapters) | `domain/ports.py`, `container.py` | The domain never imports SQLite, HTTP or a model SDK; a test enforces it |
| Aggregate with a transition table | `domain/bout.py` | One place decides which events are legal in which state |
| Event sourcing | `eventstore/store.py` | Full audit trail, replayable state, tamper evidence |
| CQRS | `eventstore/projector.py` | Read API never touches the write model; rebuildable projections |
| Transactional outbox, idempotent consumer | `eventstore/bus.py` | At-least-once delivery without double processing |
| Orchestrated saga with compensation | `orchestrator/saga.py` | Failures, timeouts and superseding pushes end cleanly: sandboxes torn down, check run closed |
| Strategy + registry | `red/strategies.py`, `blue/fixers.py` | A new bug class is a new class, nothing else changes |
| Chain of responsibility | `oracle/oracles.py`, `verify/pipeline.py` | Oracles and verification steps are independent links in a fixed order |
| Template method | `ratchet/templates.py` | Pytest regression and curl replay share one skeleton |
| Protection proxy | `gateway/gateway.py` | Agents can ask for anything and still only reach in-scope routes |
| Circuit breaker, budget | `llm/gateway.py` | A failing model API degrades to the deterministic path instead of stalling bouts |
| Retry with jittered backoff | `scm/github.py` | Transient GitHub errors do not fail a bout |
| Anti-corruption layer | `service/webhook.py` | GitHub payloads become domain events at the edge |
| Queue-based load leveling, competing consumers, bulkhead | `orchestrator/runner.py` | Bursts become queue depth; one busy installation cannot starve others |
| Policy as code | `policy/rego/gate.rego` | The merge rule is reviewable, testable data, with a parity-tested Python mirror |
| Composition root | `container.py` | One place wires adapters for the CLI, UI, service and tests |

## Security model

Sparring Partner runs untrusted code (the PR) and listens to untrusted text (model output, PR content). The design assumes both can be hostile.

| Threat | Control | Where |
|---|---|---|
| A prompt-injected red agent tries to attack something else | Every request goes through the tool gateway: route scope from this diff, known identities only, no auth or host headers, plain paths only, request budget | `gateway/gateway.py`, test `test_a_hijacked_red_agent_still_cannot_leave_scope` |
| A model claims an exploit that did not happen | Only deterministic oracles can confirm: a canary token owned by another tenant in the response, or a 2xx from a route the caller's role is not allowed to use. Canaries carry a fresh per-sandbox nonce | `oracle/oracles.py`, `sandbox/inprocess.py` |
| A blue patch smuggles in a backdoor | Patch rules (blast radius, no test edits, no CI or dependency files, no `os`/`subprocess`/`socket` imports, no `eval`/`exec`/`getattr`, size cap), then a static rescan, then re-attack with the exploit and its bypass variants, a legitimate-use control probe and the repo's tests | `blue/rules.py`, `verify/pipeline.py` |
| A patch that only blocks the exact payload | Bypass variants are confirmed on the vulnerable build and replayed against every patch | `red/agent.py`, `verify/pipeline.py`, test `test_agent_pr_findings_are_fixed_and_ratcheted` |
| Target code reaches the network or spawns processes | Requests use an in-memory ASGI transport with no socket. An audit hook refuses `socket.connect`, DNS, `subprocess` and `os.system` while sandboxed code runs, and always inside the pytest subprocess | `sandbox/egress.py`, `sandbox/pytest_guard.py` |
| Secrets leak to the target or the model | Repo tests run with a scrubbed environment (no API keys or tokens). Prompts are redacted for private keys, cloud keys, GitHub tokens and password assignments | `ratchet/runner.py`, `llm/gateway.py` |
| Forged or replayed webhooks | HMAC-SHA256 with constant-time compare; delivery ids are deduplicated in an inbox table | `service/webhook.py`, `service/app.py` |
| Someone edits the verdict after the fact | Append-only triggers plus the hash chain; a DSSE envelope with an in-toto statement signed with Ed25519 binds the verdict to the commit and the chain head | `eventstore/store.py`, `policy/attest.py` |
| An agent-authored PR approves its own fix | The gate never auto-accepts a fix on an agent-authored PR, whatever the repo config says | `policy/rego/gate.rego` |
| GitHub credentials | GitHub App with short-lived installation tokens; no personal access tokens | `scm/github.py` |
| Agent output rendered into the PR | Comment text from agents or the target is fenced and stripped of fences and table pipes | `policy/report.py` |

**Fail closed.** If a bout cannot finish (a crash, a timeout, a dead sandbox), the saga compensates and the gate returns INCONCLUSIVE with conclusion `failure` unless the repository opts into `fail_mode = "open"`.

## Scalability and operations

- **Load leveling.** Webhooks only enqueue and return 202. Workers pull from the queue, so a burst of pushes becomes queue depth, not timeouts (`/api/health` reports depth and running bouts).
- **Bulkheads.** Each GitHub installation gets its own concurrency limit, so a busy monorepo cannot starve other customers.
- **Supersede.** A new push to the same PR cancels the running bout for the old commit and skips queued ones, which saves the most expensive work.
- **Budgets everywhere.** Requests per bout, tokens per bout, a timeout per step and per bout, and a circuit breaker on the model API.
- **Cheap where it can be.** Recon skips PRs with no reachable route (docs-only PRs finish in milliseconds), and the static leads only rank hypotheses: they never block a merge on their own.
- **Measured.** `sparring bench` runs all scenarios. Offline, a full bout with two findings, three fix rounds and two ratcheted tests takes about 6 seconds, most of it in pytest subprocesses; see [evidence/bench.txt](evidence/bench.txt).

**Path to production** (not in this prototype): Postgres for the event store (the store interface already has optimistic concurrency and an outbox), a durable queue such as SQS or Pub/Sub in front of the runner, and sandboxes as Kubernetes jobs under gVisor with a deny-all network policy instead of the in-process runtime (ADR 0005). The ports make each of these an adapter swap.

## Extending it

- **New bug class:** subclass `AttackStrategy` (targets, payloads, variants, control), register it, and add a `Fixer` if there is a safe mechanical fix. Recon and the saga pick it up from the registry.
- **New oracle:** subclass `Oracle` and add it to `default_oracles()`.
- **New regression format:** subclass `ExploitTemplate` (for example a Jest or Go test).
- **New SCM or runtime:** implement the `Scm` or `SandboxRuntime` protocol and wire it in `container.py`.

## Known limitations

- The in-process sandbox and its audit hook are a tripwire, not a security boundary. They keep the demo honest offline; production needs a real isolation layer (ADR 0005).
- Recon understands FastAPI routes and SQLite-style SQL in Python. Other frameworks need new extractors.
- The deterministic fix ladders cover the code shapes in the demo app. Claude covers more shapes, and the verifier holds its patches to the same bar.
- The demo stores state in SQLite and an in-memory queue, so a process restart drops queued bouts (recorded bouts are kept).
