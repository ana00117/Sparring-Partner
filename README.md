# Sparring Partner

[![ci](https://github.com/ana00117/Sparring-Partner/actions/workflows/ci.yml/badge.svg)](https://github.com/ana00117/Sparring-Partner/actions/workflows/ci.yml)

A proof-gated merge referee for pull requests. An attacker agent probes the PR's build, a deterministic checker confirms real exploits, a defender agent patches them, the patch is attacked again, and each confirmed exploit becomes a regression test before policy allows the merge.

Each full check of one pull request is called a **bout**, like a round in a sparring match: the attacker attacks, the referee confirms what is proven, the defender patches, the patch is attacked again, and the bout ends with a verdict.

**Live demo: [sparring-partner-fkutnkspwhoncxf5a7wb2a.streamlit.app](https://sparring-partner-fkutnkspwhoncxf5a7wb2a.streamlit.app/)**

[Architecture](docs/architecture.md) · [Decision records](docs/adr) · [Test and benchmark evidence](docs/evidence) · [Demo video script](docs/demo-video-script.md)

## Demo Video Link
https://drive.google.com/file/d/1MMvkHuthl5kZdsl5cUZJK_3pdw3H98GG/view?usp=sharing

## Why

Coding agents now open more and more pull requests, and they reproduce the same mistakes at scale: an inlined query that drops the tenant check, a search box built with an f-string, an admin route without a role check. Scanners flag patterns, so reviewers drown in warnings that may not be exploitable, and nobody checks whether the fix holds against the next payload.

Sparring Partner only blocks a merge on proof. It runs the PR, attacks it, and shows the request that leaked another tenant's data. Then it fixes the bug, attacks the fix with bypass variants, and leaves a regression test behind so the bug cannot come back quietly.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.png">
  <img alt="Sparring Partner architecture: entry points, orchestration, the nine steps of a bout and the adapters behind ports" src="docs/architecture.png">
</picture>

Every component and pattern is explained in [docs/architecture.md](docs/architecture.md). The diagram's source is [docs/diagrams/architecture.html](docs/diagrams/architecture.html). The numbers below match the steps in the diagram.

1. **Recon (1)** extracts the HTTP routes, maps the changed lines to the routes that reach them (directly or through a helper), and ranks attack hypotheses. Static leads only rank hypotheses; they never block a merge on their own.
2. The **red agent (2)** attacks a fresh copy of the PR in a **sandbox (4)** seeded with synthetic tenants and canary tokens. Every request goes through the **tool gateway (3)**, which enforces route scope, identities and a budget.
3. A deterministic **oracle (5)** decides what is proven: another tenant's canary token in a response, or a 2xx from a route the caller's role may not use. A model never decides that.
4. The **blue agent (6)** proposes a patch. The **verifier (7)** applies it in a new sandbox, replays the exploit and its bypass variants, checks that legitimate use still works and runs the repo's tests. A rejected patch goes back with the reason, for up to three rounds.
5. The **ratchet (8)** writes a pytest from the exploit and keeps it only if it fails before the patch and passes after it.
6. The **policy gate (9)**, `gate.rego`, turns the evidence into a check-run conclusion, and the verdict is signed as an in-toto attestation. Every step is an event in a hash-chained, append-only log.

| Verdict | Check conclusion | Meaning |
|---|---|---|
| PASS | success | No exploit proven. Unproven static leads are listed as advisory |
| FIXED | action_required | Exploits proven and fixed; the patch and the regression tests wait for a human. A repo can set `auto_commit` to get success instead, except on PRs written by a coding agent |
| BLOCKED | failure | A proven exploit has no verified fix, or its regression test did not hold |
| INCONCLUSIVE | failure (or neutral if the repo fails open) | The bout did not finish, or the budget ran out |

The agents use Claude (`claude-opus-5-5`) when an API key is set. Without one they run deterministic strategies and fix ladders, and everything works offline. The oracle, the verifier and the policy are the same either way.

## Results

`sparring bench` runs five pull requests against Invoicely, a small multi-tenant FastAPI app in [targets/invoicely](targets/invoicely), with known ground truth:

| PR | Author | What it changes | Expected | Got |
|---|---|---|---|---|
| #41 | coding agent | Inlines an invoice lookup without the tenant check, adds an f-string search | FIXED | FIXED: IDOR and SQL injection proven, the first SQLi patch (an input filter) is bypassed by a variant, the second (bound parameters) holds; 2 regression tests |
| #42 | human | Adds an export route without the admin role check | FIXED | FIXED: missing authorization proven and fixed; 1 regression test |
| #43 | coding agent | Status filter with an allowlisted `ORDER BY` (a decoy that looks like SQLi) | PASS | PASS: attacked, nothing proven, the static lead stays advisory |
| #44 | human | README only | PASS | PASS in milliseconds, nothing to attack |
| #45 | coding agent | Share preview through an unscoped helper in another file | BLOCKED | BLOCKED: IDOR proven through the helper, no safe automatic fix, escalated |

Verdict accuracy 100%, detection of seeded bugs 100%, false findings 0, verified fixes 3 of 4, every verified fix ratcheted. A static scan alone raised 7 leads, 3 of which had no working exploit. Full output: [docs/evidence/bench.txt](docs/evidence/bench.txt).

## How it meets the judging criteria

**Functionality.** All five demo pull requests get the right verdict: 4 of 4 seeded bugs found, 0 false findings, 3 of 4 fixes verified and the fourth escalated to a human. It runs from the [live app](https://sparring-partner-fkutnkspwhoncxf5a7wb2a.streamlit.app/), the CLI or the webhook service, and CI runs lint, the Rego tests, all 143 tests and the benchmark on every push ([bench.txt](docs/evidence/bench.txt), [test-results.txt](docs/evidence/test-results.txt)). Limit: it attacks FastAPI apps for three bug classes (IDOR, SQL injection, missing authorization), and the GitHub App path is tested with a mock transport, not against live GitHub.

**Technical excellence.** Bouts are event sourced on SQLite with a hash chain, a state machine whose rules are checked by a property-based test over random event sequences, an orchestrated saga that cleans up after crashes, timeouts and cancels, and a Rego policy whose Python mirror is compared with OPA on all 640 inputs. The design is in [docs/architecture.md](docs/architecture.md) and six [decision records](docs/adr).

**Innovation.** The merge decision comes from proof, not a model's opinion: a deterministic oracle confirms the exploit, the patch is attacked again with bypass variants (PR #41's first fix is rejected by one), the exploit becomes a regression test that must fail before the patch and pass after it, and the verdict is signed. Other tools also use AI to find and re-test fixes; what is different here is the vendor-neutral, policy-driven gate and the test left behind.

**Security.** Agents reach the sandbox only through a gateway that enforces route scope, known identities and a request budget, and a prompt-injected red agent is tested to be unable to leave scope. Patches are screened for risky edits before they are re-attacked. Webhooks are HMAC-checked and deduplicated, verdicts are signed, the log is append-only and hash-chained, and the gate fails closed. Agent-authored PRs are never auto-accepted. Limit: the in-process sandbox is a tripwire, not an isolation boundary, so untrusted PRs need the gVisor runtime in [ADR 0005](docs/adr/0005-sandbox-runtime.md).

**Privacy.** Offline mode sends nothing anywhere. With Claude on, prompts contain the handler source and the files the PR changes, and they are redacted for private keys, cloud keys, GitHub and Anthropic tokens and password assignments before they leave ([test](tests/test_llm.py)); every call and its token count is logged in the event log. Attacks run against two synthetic tenants with canary tokens in a throwaway database, so no real customer data is touched. Repo tests run in a child process with a scrubbed environment (no keys or tokens) and the network blocked ([test](tests/test_ratchet.py)). The GitHub App needs only Checks, Pull requests and Contents (read) permissions and uses short-lived installation tokens. The app switches off Streamlit's usage statistics, and each browser session keeps its own temporary state, which **Start over** deletes. Limits: redaction is pattern based and can miss an unusual secret, the event log keeps each bout's diffs and exploit requests so the data directory should be treated as sensitive, and there is no retention setting yet.

**Performance.** Measured offline on a 4-CPU machine ([bench.txt](docs/evidence/bench.txt) records the hardware): the five-PR benchmark takes 8 to 12 seconds in total across our runs, 57 attack requests in all. The full loop on PR #41 (two exploits, three fix rounds, two regression tests) takes 5 to 9 seconds, and 13 on one cold first run. A docs-only PR is judged in under 0.1 seconds and the blocked PR in about 0.2. Most of the time is the pytest runs that prove each regression test. Per-bout budgets (400 requests, 400,000 tokens, 900 seconds) bound the worst case. Limit: with Claude on, model latency is added on top and we have not measured it.

**Scalability.** Webhooks only enqueue and return 202. Competing workers drain the queue, each GitHub installation has its own concurrency limit, and a newer push to the same PR cancels the older bout, all covered in [test_service.py](tests/test_service.py). Reads are served from a separate, rebuildable read model. Limit: the prototype is one process with SQLite and an in-memory queue and has not been load tested; the path to Postgres, a durable queue and Kubernetes sandboxes is in the [architecture doc](docs/architecture.md#scalability-and-operations).

**Real-world applicability.** It runs as a check on every pull request, where teams already enforce quality, and targets the problem of agent-written code. Each repo sets its own rules in `.sparring.toml` (roles, tenancy, fail open or closed, whether a human must accept fixes). A reviewer gets the PR comment, the suggested patch, the regression tests and a curl replay script ([sample bundle](docs/evidence/pr41)). New bug classes, oracles and test formats are added by registering a class ([extending it](docs/architecture.md#extending-it)).

## Quick start

Needs Python 3.12 or newer. Tested on Linux; on Windows use WSL or the hosted app.

```sh
git clone https://github.com/ana00117/Sparring-Partner.git
cd Sparring-Partner
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e ".[dev]"

sparring demo                   # one PR with a live red, blue and referee timeline
sparring bench                  # all five PRs, scored
streamlit run streamlit_app.py  # the web UI on http://localhost:8501
pytest                          # 143 tests in about 30 seconds; 2 skip without OPA
```

`sparring demo` prints the bout as it happens and writes an evidence bundle to `.sparring/out/local-invoicely-pr41/`: the PR comment, the check run, the suggested patch, the regression tests, curl replay scripts, the event log and a signed attestation you can check with `sparring verify-attestation`.

| Command | What it does |
|---|---|
| `sparring demo [scenario] [-v]` | Run one scenario with a live timeline (`-v` shows every attack request) |
| `sparring bench [--json file]` | Run every scenario and print the metrics |
| `sparring scenarios` | List the PR scenarios and their expected verdicts |
| `sparring verify-attestation file --key pem` | Check the Ed25519 signature on a verdict |
| `sparring audit` | Verify the event log hash chain |
| `sparring serve` | Run the GitHub webhook service and JSON API (`/docs` for OpenAPI) |
| `sparring webhook scenario --secret s` | Send a signed `pull_request` webhook for a scenario to a running service |

All commands take `--data DIR` for the state directory (default `.sparring`).

## Deploy the web app on Streamlit Community Cloud

The repository is ready to deploy as is: the entry file is `streamlit_app.py` at the root, dependencies are pinned in `requirements.txt`, and no secrets are needed.

1. Go to [share.streamlit.io](https://share.streamlit.io) and sign in with GitHub, using the account that owns this repository. Allow Streamlit to access your repositories when GitHub asks.
2. Click **Create app** in the upper-right corner, then choose **Yup, I have an app**.
3. Fill in the form:
   - **Repository:** `ana00117/Sparring-Partner`
   - **Branch:** `main`
   - **Main file path:** `streamlit_app.py`
   - **App URL:** optional. Type a subdomain such as `sparring-partner` to get `https://sparring-partner.streamlit.app` if it is free.
4. Click **Advanced settings**. Set **Python version** to **3.12**. Leave **Secrets** empty to run the offline agents. Click **Save**.
5. Click **Deploy**. The first build installs the requirements and takes a few minutes; the logs show progress on the right.
6. When the app opens, pick a pull request, click **Run bout** and watch the timeline. PR #41 runs the full loop: two exploits, three fix rounds and two regression tests. The **Benchmark** tab runs all five.
7. Copy the app URL from the browser. That is the live link. The hosted demo of this repository runs at https://sparring-partner-fkutnkspwhoncxf5a7wb2a.streamlit.app/.

Notes:

- To change the Python version later you have to delete the app and deploy it again with the same settings. Pick 3.12 the first time.
- Apps with no traffic for 12 hours go to sleep. Anyone who opens the link can wake it with **Yes, get this app back up!**, so open it yourself shortly before judging.
- To let Claude drive the agents, add `ANTHROPIC_API_KEY = "your key"` under **Secrets** (in the app's settings after deploying, or in step 4). A public app with a key lets every visitor spend tokens; each bout is capped by `SPARRING_TOKEN_BUDGET`, but keep the app private or leave the key out for the public demo.
- If the app shows an error after a change, click **Manage app** in the lower-right corner, open the three-dot menu and click **Reboot app**.

## Using Claude

```sh
pip install -e ".[claude]"
export ANTHROPIC_API_KEY=...        # or set it in the Streamlit secrets
sparring demo 05-share-preview      # the blue agent now asks Claude before the rule ladder
```

`SPARRING_LLM=auto` (the default) uses Claude when a key is present, `claude` requires it and `off` never calls it. Calls use structured outputs with a JSON schema, effort `high` and server-side fallbacks, go through a per-bout token budget and a circuit breaker, and are redacted for secrets first. Any refusal, timeout or error falls back to the deterministic path, and every call is recorded in the event log with its token counts.

## Running it on real pull requests

`sparring serve` exposes `POST /webhooks/github` for a GitHub App.

1. Create a GitHub App with these repository permissions: **Checks** read and write, **Pull requests** read and write, **Contents** read. Subscribe it to **Pull request** events.
2. Set the webhook URL to `https://your-host/webhooks/github` and pick a webhook secret.
3. Run the service:

   ```sh
   export SPARRING_WEBHOOK_SECRET=...            # same secret as the App
   export SPARRING_GITHUB_APP_ID=123456
   export SPARRING_GITHUB_PRIVATE_KEY=/path/to/app-private-key.pem
   sparring serve --host 0.0.0.0 --port 8000
   ```

4. Add a `.sparring.toml` to the target repository, like the one in [targets/invoicely/repo](targets/invoicely/repo/.sparring.toml). It names the app factory, a seed function that creates two tenants with canary tokens, the tenancy column, which routes need which roles, and the gate settings (`fail_mode`, `auto_commit`, `require_ratchet`).

The prototype's sandbox runs the PR in-process. That is fine for the demo targets and for code you trust, but it is not an isolation boundary for untrusted PRs; the production design runs each sandbox as a gVisor job with no network ([ADR 0005](docs/adr/0005-sandbox-runtime.md)).

<details>
<summary>Settings (environment variables)</summary>

| Variable | Default | Meaning |
|---|---|---|
| `SPARRING_DATA` | `.sparring` | State directory: event log, read model, keys, evidence |
| `SPARRING_TARGETS` | `targets` | Directory with the demo app and its PR scenarios |
| `SPARRING_LLM` | `auto` | `auto`, `claude` or `off` |
| `SPARRING_POLICY` | `auto` | `auto` (OPA if installed), `opa` or `builtin` |
| `SPARRING_OPA` | | Path to the `opa` binary if it is not on `PATH` |
| `SPARRING_MAX_ROUNDS` | `3` | Fix rounds per finding |
| `SPARRING_MAX_REQUESTS` | `400` | Attack requests per bout |
| `SPARRING_TOKEN_BUDGET` | `400000` | Model tokens per bout |
| `SPARRING_BOUT_TIMEOUT` | `900` | Seconds per bout |
| `SPARRING_STEP_TIMEOUT` | `60` | Seconds to boot a sandbox |
| `SPARRING_TEST_TIMEOUT` | `120` | Seconds per pytest run |
| `SPARRING_WORKERS` | `4` | Concurrent bouts |
| `SPARRING_PER_INSTALLATION` | `2` | Concurrent bouts per GitHub installation |
| `SPARRING_WEBHOOK_SECRET` | | Required for the webhook endpoint |
| `SPARRING_GITHUB_APP_ID` | | GitHub App id; with the key below it turns on GitHub mode |
| `SPARRING_GITHUB_PRIVATE_KEY` | | Path to the GitHub App private key (PEM) |
| `SPARRING_KEEP_WORKSPACES` | | Set to `1` to keep bout workspaces for debugging |

</details>

## Tests and evidence

```sh
pytest                     # unit, property-based, contract, service, end-to-end and UI tests
ruff check . && ruff format --check .
opa test sparring/policy/rego -v
sh scripts/evidence.sh     # regenerates everything in docs/evidence
```

The suite covers the state machine (with a property-based walk over random event sequences), the event store's append-only and tamper checks, recon, the gateway and oracles, every fix ladder and patch rule, the policy (including a parity check of the Python mirror against OPA on all 640 input combinations), attestation signing and tampering, the Claude adapter's request shape and failure modes, a prompt-injected red agent that tries to leave scope, sandbox egress, the GitHub adapter's retries, the webhook service, the runner's supersede and bulkhead behavior, saga compensation on crash, timeout and cancel, all five scenarios end to end, the CLI and the Streamlit app. The latest results are in [docs/evidence](docs/evidence): [test-results.txt](docs/evidence/test-results.txt), [rego-tests.txt](docs/evidence/rego-tests.txt), [bench.txt](docs/evidence/bench.txt), [a full demo run](docs/evidence/demo-01-agent-search.txt) and [its evidence bundle](docs/evidence/pr41).

## Project layout

```
sparring/
  domain/        Bout aggregate, events, value objects, ports (no infrastructure imports)
  orchestrator/  saga and runner
  recon/         route extraction, diff reachability, static leads
  red/           attack strategies and the red agent
  gateway/       tool gateway between agents and the sandbox
  oracle/        canary and access-matrix oracles
  blue/          fix ladders, patch rules and the blue agent
  verify/        verification pipeline
  ratchet/       regression test synthesis and the sandboxed pytest runner
  policy/        gate.rego, the builtin mirror, PR comment, attestation
  eventstore/    event store, outbox, bus, projector
  sandbox/       in-process runtime and egress guard
  scm/           local scenarios and the GitHub App adapter
  llm/           LLM gateway and the Claude adapter
  service/       FastAPI webhook and read API
  cli.py, demo.py, timeline.py, workspace.py, container.py, config.py
streamlit_app.py web UI
targets/         Invoicely, the deliberately vulnerable demo app, and five PR scenarios
tests/           test suite
docs/            architecture (with the diagram and its source), decision records, evidence, demo video script
```

## Team

Avani Gaur and Ananya. Released under the [MIT License](LICENSE).
