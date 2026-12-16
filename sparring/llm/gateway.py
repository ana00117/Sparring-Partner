import logging
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from sparring.domain.ports import LlmProvider, LlmRefusal

log = logging.getLogger(__name__)

SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL), "[REDACTED KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED AWS KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED GITHUB TOKEN]"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), "[REDACTED API KEY]"),
    (
        re.compile(r"""(?i)\b(password|secret|api_key|apikey|token)(\s*[=:]\s*)(["'])[^"'\n]{6,}\3"""),
        r"\1\2\3[REDACTED]\3",
    ),
]


def redact(text: str) -> str:
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class CircuitBreaker:
    def __init__(self, threshold: int = 3, cooldown: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.threshold = threshold
        self.cooldown = cooldown
        self._clock = clock
        self._failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        if self._opened_at is None:
            return "closed"
        return "half-open" if self._clock() - self._opened_at >= self.cooldown else "open"

    def allow(self) -> bool:
        return self.state != "open"

    def record_success(self) -> None:
        self._failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._failures += 1
        if self.state == "half-open" or self._failures >= self.threshold:
            self._opened_at = self._clock()


@dataclass(frozen=True)
class LlmCall:
    purpose: str
    outcome: str
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0


Recorder = Callable[[LlmCall], Awaitable[None]]


class LlmGateway:
    """Shared by every bout: holds the provider and one circuit breaker per process."""

    def __init__(self, provider: LlmProvider | None, breaker: CircuitBreaker | None = None):
        self.provider = provider
        self.breaker = breaker or CircuitBreaker()

    @property
    def enabled(self) -> bool:
        return self.provider is not None

    def session(self, token_budget: int, recorder: Recorder | None = None) -> "LlmSession":
        return LlmSession(self, token_budget, recorder)


@dataclass
class LlmSession:
    """Per-bout view of the gateway with its own token budget. Every failure mode returns None, so callers fall
    back to the deterministic path and the bout still runs."""

    gateway: LlmGateway
    token_budget: int
    recorder: Recorder | None = None
    spent: int = 0
    calls: list[LlmCall] = field(default_factory=list)

    @property
    def enabled(self) -> bool:
        return self.gateway.enabled

    async def complete_json(self, purpose: str, system: str, prompt: str, schema: dict) -> dict | None:
        provider = self.gateway.provider
        if provider is None:
            return None
        if self.spent >= self.token_budget:
            return await self._note(LlmCall(purpose, "budget exhausted"))
        if not self.gateway.breaker.allow():
            return await self._note(LlmCall(purpose, "circuit open"))
        try:
            result = await provider.complete_json(redact(system), redact(prompt), schema)
        except LlmRefusal as exc:
            self.gateway.breaker.record_success()
            return await self._note(LlmCall(purpose, f"refused: {exc}", provider.name))
        except Exception as exc:
            self.gateway.breaker.record_failure()
            log.warning("llm call for %s failed: %s", purpose, exc)
            return await self._note(LlmCall(purpose, f"error: {type(exc).__name__}", provider.name))
        self.gateway.breaker.record_success()
        self.spent += result.input_tokens + result.output_tokens
        await self._note(LlmCall(purpose, "ok", result.model, result.input_tokens, result.output_tokens))
        return result.data

    async def _note(self, call: LlmCall) -> None:
        self.calls.append(call)
        if self.recorder:
            await self.recorder(call)
        return None
