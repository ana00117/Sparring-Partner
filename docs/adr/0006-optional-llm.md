# 6. Claude is optional and fenced in

Status: accepted

## Context

Claude makes the red agent more inventive and the blue agent able to patch code shapes the rule-based ladders do not know. But the gate must keep working when the model API is down, slow, rate limited, or declines a request, and the demo must run without a key.

## Decision

When `ANTHROPIC_API_KEY` is set and `SPARRING_LLM` is not `off`, the agents call `claude-opus-5-5` through `LlmGateway`. Requests use structured outputs (`output_config.format` with a JSON schema) so replies are machine-checkable, effort `high`, and server-side fallbacks for policy declines. Prompts are redacted before they leave. Each bout has a token budget, and a circuit breaker stops calls after repeated failures. Every failure mode returns nothing, and the agent falls back to its deterministic path. Every call is recorded as an `AgentCallRecorded` event with its token counts.

## Consequences

- Offline and online bouts produce the same kinds of evidence and are judged by the same oracles and policy.
- Model cost per bout is bounded and visible in the event log.
- A refusal or outage lowers coverage instead of failing the bout.
