# Demo video script

Target length 4:45, under the 5:00 limit, for one narrator. Everything is shown in the live app at https://sparring-partner-fkutnkspwhoncxf5a7wb2a.streamlit.app/ plus a few seconds of the GitHub repository. The voiceover is about 640 words, a relaxed pace of 140 words a minute.

## Before you record

- Open the live app and wake it if it is asleep. Run PR #45 and PR #41 once so the real takes are warm, then click **Start over** in the sidebar so the audit log starts clean.
- Browser at 1920x1080, zoom 110 to 125 percent, one window, bookmarks bar hidden, notifications off.
- Second tab: https://github.com/ana00117/Sparring-Partner, scrolled to the README's Results table.
- Recorder: OBS, Loom or the Xbox Game Bar (Windows key + Alt + R). Record the browser window with your microphone.
- Rehearse the clicks once. Each section lists exactly what to click.

## Shot list

| Time | On screen | Do this |
|---|---|---|
| 0:00 to 0:25 | **Bout** tab | Pick **PR #45: Let customers preview sent invoices**, click **Run bout**, let the red BLOCKED panel appear |
| 0:25 to 0:55 | Same screen, verdict panel | Scroll slowly over the escalated finding |
| 0:55 to 1:35 | **Architecture** tab | Click the tab. Point at the steps 1 to 9 in order |
| 1:35 to 2:10 | **Bout** tab, PR #41 | Pick **PR #41**, open **Show the PR diff**, then close it and click **Run bout** |
| 2:10 to 2:50 | Timeline and results | Point at the amber REFEREE lines, then scroll to the FIXED panel, F1 and the regression test |
| 2:50 to 3:15 | **Signed attestation**, then **Audit log** tab | Open **What if someone edits the verdict to PASS?**, then click **Try to rewrite the latest event** |
| 3:15 to 3:50 | **Benchmark** tab, then GitHub | Click **Run the benchmark**, wait for the five numbers, switch to the README Results table |
| 3:50 to 4:25 | GitHub README, top | Scroll to the architecture image |
| 4:25 to 4:45 | App header | Nothing |

## Voiceover

### 0:00 Cold open

"This pull request was written by a coding agent. It lets customers preview an invoice before sending it. Looks fine. We just ran it through Sparring Partner, and it is blocked. Not because a scanner found a suspicious pattern, but because our attacker actually read another company's invoice through it, and there is no safe automatic fix, so a person has to look."

### 0:25 The problem

"Coding agents now open more and more pull requests, and they repeat the same security mistakes at scale: a query that forgets the tenant check, a search box built by gluing strings into SQL, an admin route without a role check. Scanners flag patterns, so reviewers drown in warnings that may not be real. And when someone does write a fix, nobody checks whether it survives the next payload. We wanted a merge gate that only blocks on proof."

### 0:55 How it works

"Here is the architecture. When a PR is pushed, recon finds the routes the change can reach. A red agent attacks a sandboxed build of the PR, filled with fake tenants and secret canary values. Every request goes through a gateway that keeps it in scope. Then a deterministic oracle decides: if another tenant's canary shows up in a response, the exploit is proven. A model never gets to call its own attack a success. A blue agent proposes a patch, the verifier attacks the patch again with bypass variants, the exploit becomes a regression test, and a policy written in Rego sets the check result. Every step is written to a tamper-evident log."

### 1:35 A full bout

"Now PR 41, also from a coding agent. It inlines an invoice lookup and drops the tenant check, and it adds a search built with an f-string. In review, both look harmless. Let's run it. Recon finds two reachable routes, and within a second the referee confirms two exploits: SQL injection on search and an insecure direct object reference on the invoice page."

### 2:10 The fix has to survive

"Watch the SQL injection fix. The blue agent first tries an input filter. The verifier replays a bypass variant with comments instead of spaces, and it gets through, so the patch is rejected. Round two binds the input as query parameters, and that one holds against the exploit, every variant and the app's own tests. Both exploits become regression tests that fail before the patch and pass after it. The verdict is FIXED, and the check asks a human to accept the patch before the merge."

### 2:50 Proof you can audit

"Every verdict is signed. If someone edits this one to say PASS, the signature check rejects it. And the log behind it is append-only: when we try to rewrite the latest event, the database refuses, and each event is chained by hash to the one before it."

### 3:15 Tested and measured

"We benchmark it on five pull requests with known answers, including a decoy that looks like SQL injection but isn't, and a docs-only change. It gets every verdict right, finds every seeded bug, raises zero false alarms, verifies three of four fixes and blocks the one it can't fix safely. A static scan alone raised seven leads, and three of them had no working exploit, so we report those as advisory instead of blocking. Behind that are 143 automated tests, and the full results are in the repository."

### 3:50 Why this is different

"Tools like Snyk and OpenAI's Codex Security already use AI to find vulnerabilities and suggest fixes. Our focus is the merge decision itself. The verdict comes from a deterministic oracle and a policy file you can read, not from a model's opinion. It runs as a check on the pull request, works with or without Claude, and every exploit it proves becomes a permanent regression test, so the same bug cannot quietly come back."

### 4:25 Close

"Sparring Partner attacks your pull request before an attacker does, and it only blocks on proof. The code, the architecture and the live demo are linked below. Thanks for watching."

## If something goes wrong while recording

- The app shows "Yes, get this app back up!": click it, wait for it to load, then start the take again.
- A bout seems stuck: wait 20 seconds. If nothing changes, click **Start over** and run it again.
- You run over 5:00: cut the PR diff in the 1:35 section and the evidence scroll at 3:15. That saves about 20 seconds.
