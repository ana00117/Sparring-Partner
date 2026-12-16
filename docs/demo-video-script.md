# Demo video script

Target length 4:40, under the 5:00 limit with room to spare. Everything is shown in the deployed Streamlit app, plus a few seconds of the GitHub repository. The voiceover is about 550 words, a comfortable pace for one speaker; split it between two speakers at the marked handover if you like.

## Before you record

- Open the live app and wake it if it is asleep. Run PR #41 once so the first real take is warm, then click **Start over** in the sidebar so the audit log starts clean.
- Browser at 1920x1080, zoom 110 to 125 percent, one window, bookmarks bar hidden, notifications off.
- Second tab: the GitHub repository, scrolled to the README's Results table.
- Recorder: OBS, Loom or the Xbox Game Bar (Windows key + Alt + R). Record the browser window, with your microphone.
- Practice the clicks once. Each segment below lists exactly what to click.

## Shot list and voiceover

| Time | On screen | Do this |
|---|---|---|
| 0:00 to 0:20 | App, **Bout** tab, title visible | Nothing. Let the title sit |
| 0:20 to 0:50 | **How it works** tab | Click the tab. Point at the diagram left to right as you name each step |
| 0:50 to 1:10 | **Bout** tab, PR #41 selected | Click **Bout**. Open **Show the PR diff**, scroll to the f-string search and the inlined lookup |
| 1:10 to 2:05 | Timeline running for PR #41 | Close the diff, click **Run bout**. Point at each REFEREE line as it appears |
| 2:05 to 2:50 | Results under the timeline | Scroll through F1 (exploit, variants, regression test), the suggested patch and the PR comment |
| 2:50 to 3:10 | **Signed attestation** section | Open **What if someone edits the verdict to PASS?** |
| 3:10 to 3:40 | **Benchmark** tab | Click **Run the benchmark**, wait for the metrics |
| 3:40 to 4:05 | **Audit log** tab | Click **Try to rewrite the latest event**, then **Rebuild the read model from the log** |
| 4:05 to 4:25 | GitHub repository tab | Scroll the README: Results table, then the evidence links |
| 4:25 to 4:40 | Back to the app title | Nothing |

### 0:00 Hook

"Coding agents now open a large share of pull requests, and they repeat the same security mistakes at scale. Scanners flag patterns, reviewers drown in warnings, and nobody checks whether a fix actually holds. This is Sparring Partner, a merge referee that only blocks on proof."

### 0:20 How it works

"When a PR opens, recon finds the routes the diff can reach. A red agent attacks a sandboxed copy of the PR with fake tenants and canary data. A deterministic oracle decides what is proven, so no model gets to call its own exploit real. A blue agent proposes a patch, and we attack the patch again with bypass variants. If it holds, the exploit becomes a regression test, and a policy written in Rego sets the check result."

### 0:50 The pull request

"Here is PR 41, opened by a coding agent on a multi-tenant invoicing app. It adds a search box built with an f-string, and it inlines an invoice lookup that quietly drops the tenant check. Both look harmless in review."

### 1:10 The bout

"Let's run it. The attacker logs in as a user from the Globex tenant. First proof: SQL injection on search, and the oracle saw three canary tokens that belong to Acme. Second proof: the invoice lookup hands Globex an Acme invoice.

Now the defense. The first patch for the injection is what a hurried human writes: an input filter. The referee replays a bypass variant, it gets through, and the patch is rejected. Round two binds the input as a query parameter, and that one holds against the exploit, all variants, a legitimate search and the repo's own tests. The IDOR fix scopes the query to the caller's tenant."

*(Optional handover to the second speaker here.)*

### 2:05 The evidence

"Each finding comes with the exact request, the variants that also worked, and a regression test that failed before the patch and passes after it. Here is the suggested patch, and here is the comment the PR gets. The verdict is FIXED with action required: because a coding agent wrote this PR, a human has to accept the patch."

### 2:50 Signed verdict

"The verdict is signed as an in-toto attestation. If anyone edits it to say PASS, the signature check rejects it."

### 3:10 Benchmark

"We built five pull requests with known answers, including a decoy that looks like SQL injection but uses an allowlist, and a bug hidden in a helper in another file. All five verdicts are right, every seeded bug is found, there are no false findings, and every verified fix is ratcheted into a test. A static scan alone raised seven leads, three of them with no working exploit; we report those as advisory instead of blocking the merge. The one bug we could not fix automatically is blocked and escalated with its evidence."

### 3:40 Audit trail

"Every step is an event in an append-only log with a hash chain. Try to rewrite history and the database refuses. The read model can be rebuilt from the log at any time."

### 4:05 The repository

"The code is on GitHub: event sourcing, a saga with compensation, policy as code with a parity test against OPA, a GitHub App webhook service, and 143 automated tests that run in about 25 seconds. It works fully offline, and uses Claude for smarter attacks and patches when a key is set."

### 4:25 Close

"Sparring Partner: prove it, fix it, attack the fix, and never ship the same bug twice. Thanks for watching."

## If something goes wrong while recording

- The app shows "Yes, get this app back up!": click it, wait for it to load, and start the take again.
- A bout looks slow: it is the first run after waking. Run it once more; later runs are faster.
- You run out of time: cut the 4:05 repository segment first, then shorten the benchmark segment to its first two sentences.
