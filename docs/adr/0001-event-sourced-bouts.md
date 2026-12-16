# 1. Bouts are event sourced with a hash-chained log

Status: accepted

## Context

A merge gate that blocks or passes code has to explain itself months later. Reviewers and auditors ask what was attacked, what was proven, which patch was tried and why the gate decided what it did. A mutable status row cannot answer that, and a log that can be edited proves nothing.

## Decision

Every state change of a bout is an immutable, versioned domain event appended to a per-bout stream with optimistic concurrency. The Bout aggregate validates each event against a transition table before it is stored. SQLite triggers make the table append-only, and each row carries a SHA-256 hash over the previous hash and every stored field. Events reach subscribers through a transactional outbox; the read model is a projection that can be rebuilt at any time.

## Consequences

- The PR comment, the API and the Streamlit UI are all views over the same events.
- Editing history is detectable (`sparring audit`, `/api/audit`), and the attestation pins the chain head at verdict time.
- Event schemas become contracts. A snapshot test fails when a schema changes without a new event version.
- SQLite is enough for the prototype. Production moves the store to Postgres behind the same interface.
