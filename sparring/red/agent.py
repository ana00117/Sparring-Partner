from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from sparring.domain.events import AttackAttempted, DomainEvent, ExploitConfirmed
from sparring.domain.model import AttackRequest, AttackResponse, ControlProbe, Finding, Hypothesis, Proof
from sparring.gateway.gateway import BudgetExhausted, ScopeViolation, ToolGateway
from sparring.llm.gateway import LlmSession
from sparring.oracle.oracles import OracleChain, control_holds

from .strategies import AttackContext, AttackStrategy, StrategyRegistry

Record = Callable[[DomainEvent], Awaitable[None]]

SYSTEM = """You are the red agent in Sparring Partner, an authorized automated security test. You attack a \
disposable sandbox copy of the customer's app that holds only synthetic canary data and has no network access. \
Propose HTTP requests that could make the route leak another tenant's data or skip an authorization check. \
A deterministic oracle judges every request, so only propose requests you believe could work. Use only the \
identities listed, and only the route you are given."""

ATTACK_SCHEMA = {
    "type": "object",
    "properties": {
        "attacks": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
                    "path": {"type": "string"},
                    "identity": {"type": "string"},
                    "query": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {"name": {"type": "string"}, "value": {"type": "string"}},
                            "required": ["name", "value"],
                            "additionalProperties": False,
                        },
                    },
                },
                "required": ["method", "path", "identity", "query"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["attacks"],
    "additionalProperties": False,
}


@dataclass
class RoundResult:
    findings: list[Finding]
    attempts: int
    exhausted: bool


class RedAgent:
    def __init__(
        self, strategies: StrategyRegistry, oracle: OracleChain, llm: LlmSession | None = None, max_variants: int = 3
    ):
        self._strategies = strategies
        self._oracle = oracle
        self._llm = llm
        self._max_variants = max_variants

    async def attack(
        self, hypotheses: tuple[Hypothesis, ...], gateway: ToolGateway, ctx: AttackContext, head: Path, record: Record
    ) -> RoundResult:
        findings: list[Finding] = []
        try:
            for hypothesis in hypotheses:
                strategy = self._strategies.get(hypothesis.strategy)
                planned = await self._plan(hypothesis, ctx, head)
                confirmed: list[tuple[AttackRequest, Proof, AttackResponse]] = []
                for request in [*planned, *strategy.payloads(hypothesis, ctx)]:
                    outcome = await self._try(hypothesis, request, gateway, ctx, record)
                    if outcome:
                        confirmed.append((request, *outcome))
                        if len(confirmed) >= strategy.wanted:
                            break
                if confirmed:
                    finding = await self._finding(
                        len(findings) + 1, hypothesis, strategy, confirmed, gateway, ctx, head, record
                    )
                    findings.append(finding)
                    await record(ExploitConfirmed(finding=finding))
        except BudgetExhausted:
            return RoundResult(findings, len(gateway.calls), exhausted=True)
        return RoundResult(findings, len(gateway.calls), exhausted=False)

    async def _try(
        self, hypothesis: Hypothesis, request: AttackRequest, gateway: ToolGateway, ctx: AttackContext, record: Record
    ) -> tuple[Proof, AttackResponse] | None:
        response = await self._send(hypothesis, request, gateway, record)
        if response is None:
            return None
        proof = self._oracle.judge(request, response, ctx.world, ctx.manifest)
        return (proof, response) if proof else None

    @staticmethod
    async def _send(
        hypothesis: Hypothesis, request: AttackRequest, gateway: ToolGateway, record: Record
    ) -> AttackResponse | None:
        """Every request that reaches the gateway is recorded, including the ones it refuses."""
        attempt = {"hypothesis_id": hypothesis.id, "strategy": hypothesis.strategy, "request": request}
        try:
            response = await gateway.send(request)
        except ScopeViolation as exc:
            await record(AttackAttempted(**attempt, status=0, rejected=str(exc)))
            return None
        await record(AttackAttempted(**attempt, status=response.status))
        return response

    async def _finding(
        self,
        number: int,
        hypothesis: Hypothesis,
        strategy: AttackStrategy,
        confirmed: list[tuple[AttackRequest, Proof, AttackResponse]],
        gateway: ToolGateway,
        ctx: AttackContext,
        head: Path,
        record: Record,
    ) -> Finding:
        exploit, proof, response = confirmed[0]
        candidates = strategy.variants(hypothesis, exploit, [c[0] for c in confirmed], ctx)
        candidates += await self._plan(hypothesis, ctx, head, exploit=exploit)
        variants: list[AttackRequest] = []
        seen = {exploit.describe()}
        for candidate in candidates:
            if len(variants) >= self._max_variants or candidate.describe() in seen:
                continue
            seen.add(candidate.describe())
            variant = candidate.model_copy(update={"source": "variant"})
            if await self._try(hypothesis, variant, gateway, ctx, record):
                variants.append(variant)
        control = await self._calibrate(
            hypothesis, strategy.control(hypothesis, exploit, proof, ctx), gateway, ctx, record
        )
        return Finding(
            id=f"F{number}",
            hypothesis_id=hypothesis.id,
            strategy=strategy.name,
            cwe=strategy.cwe,
            title=strategy.title,
            severity=strategy.severity,
            route=hypothesis.route,
            exploit=exploit,
            proof=proof,
            variants=tuple(variants),
            control=control,
            excerpt=response.body[:600],
        )

    async def _calibrate(
        self, hypothesis: Hypothesis, probe: ControlProbe, gateway: ToolGateway, ctx: AttackContext, record: Record
    ) -> ControlProbe | None:
        """Check the legitimate request against the original build so verification only expects what was true."""
        response = await self._send(hypothesis, probe.request, gateway, record)
        if response is None:
            return None
        if control_holds(probe, response, ctx.world):
            return probe
        relaxed = probe.model_copy(update={"expect_canary_of": None})
        return relaxed if control_holds(relaxed, response, ctx.world) else None

    async def _plan(
        self, hypothesis: Hypothesis, ctx: AttackContext, head: Path, exploit: AttackRequest | None = None
    ) -> list[AttackRequest]:
        if not (self._llm and self._llm.enabled):
            return []
        route = hypothesis.route
        lines = (head / route.file).read_text().splitlines()[route.line - 1 : route.end_line]
        identities = ", ".join(f"{name} (role {i.role}, tenant {i.tenant})" for name, i in ctx.world.identities.items())
        task = (
            f"This request already worked: {exploit.describe()}. Propose up to 4 bypass variants that a patch "
            "blocking only this exact payload would miss."
            if exploit
            else f"Propose up to 6 requests that test {hypothesis.strategy} on parameter {hypothesis.param or 'n/a'}."
        )
        prompt = f"""Route: {route.key} ({route.file}:{route.line})
Identities: {identities}, anonymous
Static leads: {", ".join(hypothesis.leads) or "none"}
Handler source:
{chr(10).join(lines)}

{task}"""
        purpose = f"red {'variants' if exploit else 'plan'} {hypothesis.id}"
        data = await self._llm.complete_json(purpose, SYSTEM, prompt, ATTACK_SCHEMA)
        planned = []
        for item in (data or {}).get("attacks", [])[:6]:
            try:
                planned.append(
                    AttackRequest(
                        method=item["method"],
                        path=item["path"],
                        identity=item["identity"],
                        query={q["name"]: q["value"] for q in item.get("query", [])},
                        source="claude",
                    )
                )
            except (KeyError, TypeError, ValidationError):
                continue
        return planned
