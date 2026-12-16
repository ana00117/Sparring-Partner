# 5. In-process sandbox for the demo, gVisor for production

Status: accepted

## Context

The red agent attacks a running copy of the PR. That copy is untrusted code. A real deployment needs kernel-level isolation and no network. The hackathon demo has to run offline on a laptop and on Streamlit Community Cloud, where containers cannot be started.

## Decision

The prototype ships `InProcessRuntime`: it loads the target package under a private module alias, seeds a fresh database with nonce-tagged canaries, and serves requests over an in-memory ASGI transport, so there is no socket to anything. A process-wide audit hook refuses network and process-spawning calls while sandboxed code runs, and always inside the pytest subprocess that runs the repo's tests with a scrubbed environment. The runtime sits behind the `SandboxRuntime` port.

The production runtime is a Kubernetes job per sandbox under gVisor (runsc), with a deny-all NetworkPolicy, no service account token, a read-only root filesystem and CPU, memory and time limits. It implements the same port.

## Consequences

- The demo is honest about egress: tests prove that sockets are refused inside the sandbox.
- Audit hooks are a tripwire, not a boundary. The README and the architecture document say so, and the prototype must not be pointed at untrusted repositories as is.
- Swapping in the production runtime does not touch the saga, the agents or the oracles.
