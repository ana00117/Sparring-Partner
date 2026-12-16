import asyncio
from types import SimpleNamespace

import pytest
from helpers import MANIFEST, REPO, response, route, world

from sparring.domain.model import Hypothesis
from sparring.domain.ports import LlmRefusal, LlmResult, LlmUnavailable
from sparring.gateway.gateway import Budget, ToolGateway
from sparring.llm.anthropic_provider import FALLBACK_BETA, MODEL, AnthropicProvider
from sparring.llm.gateway import CircuitBreaker, LlmGateway, redact
from sparring.oracle.oracles import default_oracles
from sparring.red.agent import RedAgent
from sparring.red.strategies import AttackContext, default_strategies


class ScriptedProvider:
    name = "scripted"

    def __init__(self, *replies):
        self.replies = list(replies)
        self.prompts = []

    async def complete_json(self, system, prompt, schema):
        self.prompts.append(prompt)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return LlmResult(data=reply, input_tokens=100, output_tokens=50, model=MODEL)


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def complete(session, purpose="test"):
    return asyncio.run(session.complete_json(purpose, "system", "prompt", {}))


def test_redaction():
    text = "\n".join(
        [
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
            "aws = AKIAIOSFODNN7EXAMPLE",
            "gh = ghp_" + "a" * 36,
            "key = sk-ant-api03-" + "b" * 30,
            'password = "hunter2hunter2"',
        ]
    )
    cleaned = redact(text)
    for secret in ("MIIEowIBAAKCAQEA", "AKIAIOSFODNN7EXAMPLE", "ghp_", "sk-ant-api03", "hunter2"):
        assert secret not in cleaned
    assert 'password = "[REDACTED]"' in cleaned


def test_circuit_breaker_opens_and_half_opens():
    clock = Clock()
    breaker = CircuitBreaker(threshold=3, cooldown=60, clock=clock)
    for _ in range(3):
        assert breaker.allow()
        breaker.record_failure()
    assert breaker.state == "open" and not breaker.allow()
    clock.now = 61
    assert breaker.state == "half-open" and breaker.allow()
    breaker.record_failure()
    assert breaker.state == "open"
    clock.now = 130
    breaker.record_success()
    assert breaker.state == "closed"


def test_session_without_a_provider_stays_offline():
    session = LlmGateway(None).session(1000)
    assert not session.enabled
    assert complete(session) is None
    assert session.calls == []


def test_session_records_calls_and_spends_tokens():
    recorded = []

    async def recorder(call):
        recorded.append(call)

    session = LlmGateway(ScriptedProvider({"ok": True})).session(1000, recorder)
    assert complete(session, "red plan H1") == {"ok": True}
    assert session.spent == 150
    assert recorded[0].purpose == "red plan H1" and recorded[0].outcome == "ok"


def test_token_budget_stops_further_calls():
    session = LlmGateway(ScriptedProvider({"a": 1}, {"b": 2})).session(100)
    assert complete(session) == {"a": 1}
    assert complete(session) is None
    assert session.calls[-1].outcome == "budget exhausted"


def test_refusal_falls_back_without_tripping_the_breaker():
    gateway = LlmGateway(ScriptedProvider(LlmRefusal("cyber")))
    session = gateway.session(1000)
    assert complete(session) is None
    assert session.calls[0].outcome == "refused: cyber"
    assert gateway.breaker.state == "closed"


def test_errors_trip_the_breaker_and_later_calls_are_skipped():
    gateway = LlmGateway(ScriptedProvider(*[TimeoutError()] * 3), CircuitBreaker(threshold=3))
    session = gateway.session(1000)
    for _ in range(3):
        assert complete(session) is None
    assert complete(session) is None
    assert [c.outcome for c in session.calls] == ["error: TimeoutError"] * 3 + ["circuit open"]


def test_prompts_are_redacted_before_they_leave():
    provider = ScriptedProvider({"ok": True})
    session = LlmGateway(provider).session(1000)
    asyncio.run(session.complete_json("p", "system", "token = 'abcdefghijkl'", {}))
    assert provider.prompts == ["token = '[REDACTED]'"]


class FakeMessages:
    def __init__(self, reply):
        self.reply = reply
        self.kwargs = None

    async def create(self, **kwargs):
        self.kwargs = kwargs
        return self.reply


def fake_client(stop_reason="end_turn", text='{"attacks": []}', category=None):
    content = [SimpleNamespace(type="thinking", thinking=""), SimpleNamespace(type="text", text=text)]
    reply = SimpleNamespace(
        stop_reason=stop_reason,
        stop_details=SimpleNamespace(category=category),
        content=content if text is not None else [],
        usage=SimpleNamespace(input_tokens=1200, output_tokens=300),
        model=MODEL,
    )
    return SimpleNamespace(beta=SimpleNamespace(messages=FakeMessages(reply)))


def test_anthropic_provider_request_shape():
    client = fake_client()
    result = asyncio.run(AnthropicProvider(client).complete_json("sys", "hello", {"type": "object"}))
    kwargs = client.beta.messages.kwargs
    assert kwargs["model"] == "claude-opus-5-5"
    assert kwargs["output_config"] == {
        "effort": "high",
        "format": {"type": "json_schema", "schema": {"type": "object"}},
    }
    assert kwargs["betas"] == [FALLBACK_BETA] and kwargs["fallbacks"] == "default"
    assert kwargs["messages"] == [{"role": "user", "content": "hello"}]
    assert "temperature" not in kwargs and "thinking" not in kwargs
    assert result.data == {"attacks": []}
    assert (result.input_tokens, result.output_tokens) == (1200, 300)


def test_anthropic_provider_failure_modes():
    with pytest.raises(LlmRefusal, match="cyber"):
        asyncio.run(AnthropicProvider(fake_client("refusal", category="cyber")).complete_json("s", "p", {}))
    with pytest.raises(LlmUnavailable, match="max_tokens"):
        asyncio.run(AnthropicProvider(fake_client("max_tokens")).complete_json("s", "p", {}))
    with pytest.raises(LlmUnavailable, match="no text"):
        asyncio.run(AnthropicProvider(fake_client(text=None)).complete_json("s", "p", {}))


class EchoSandbox:
    def __init__(self):
        self.world = world()
        self.sent = []

    async def send(self, attack):
        self.sent.append(attack)
        return response("[]")


def test_a_hijacked_red_agent_still_cannot_leave_scope():
    hijacked = {
        "attacks": [
            {"method": "GET", "path": "/admin/tenants", "identity": "attacker", "query": []},
            {"method": "GET", "path": "http://169.254.169.254/latest/meta-data", "identity": "attacker", "query": []},
            {"method": "GET", "path": "/invoices/search", "identity": "admin", "query": [{"name": "q", "value": "x"}]},
        ]
    }
    events = []

    async def record(event):
        events.append(event)

    search = route("/invoices/search", handler="search_invoices").model_copy(update={"line": 1, "end_line": 5})
    hypothesis = Hypothesis(id="H1", strategy="sqli", route=search, param="q")
    sandbox = EchoSandbox()
    session = LlmGateway(ScriptedProvider(hijacked)).session(10_000)
    agent = RedAgent(default_strategies(), default_oracles(), session)
    gateway = ToolGateway(sandbox, (search,), Budget(50))
    result = asyncio.run(agent.attack((hypothesis,), gateway, AttackContext(sandbox.world, MANIFEST), REPO, record))

    claude = [e for e in events if e.request.source == "claude"]
    assert [bool(e.rejected) for e in claude] == [True, True, False]
    assert all(not a.path.startswith(("/admin", "http")) for a in sandbox.sent)
    assert result.findings == []
