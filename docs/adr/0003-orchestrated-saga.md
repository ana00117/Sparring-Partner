# 3. One orchestrated saga per bout, with compensation

Status: accepted

## Context

A bout acquires things that must be released: sandboxes, workspaces on disk, an in-progress check run on GitHub. It can fail in any step, run out of time, or be made pointless by a newer push. Choreography through events would spread that cleanup logic across many handlers.

## Decision

A single `BoutSaga` coroutine drives the bout and records every step as an event through the aggregate. Each acquired resource is registered for release. Exceptions and timeouts end in `BoutCompensated` and an INCONCLUSIVE verdict from the policy; cancellation by a newer push ends in `BoutCancelled` and a cancelled check run. Workspaces are deleted in all cases.

## Consequences

- The happy path reads top to bottom in one file, and failure handling is in one place.
- The gate fails closed by default: an unfinished bout is a failing check unless the repo opts into `fail_mode = "open"`.
- The runner can cancel a bout at any await point without leaking a sandbox.
