"""Composition root: the one place that picks adapters for the ports and wires the services together."""

import logging
from dataclasses import dataclass

from sparring.blue.fixers import FixerRegistry, default_fixers
from sparring.config import Settings
from sparring.domain.ports import LlmProvider, PolicyEngine, SandboxRuntime, Scm
from sparring.eventstore.bus import EventBus, IdempotentConsumer, OutboxRelay
from sparring.eventstore.projector import Projector
from sparring.eventstore.store import EventStore
from sparring.llm.anthropic_provider import AnthropicProvider, credentials_present
from sparring.llm.gateway import LlmGateway
from sparring.oracle.oracles import OracleChain, default_oracles
from sparring.orchestrator.saga import BoutSaga
from sparring.policy.attest import Attestor
from sparring.policy.engine import select_policy
from sparring.ratchet.synth import Ratchet
from sparring.recon.recon import Recon
from sparring.red.strategies import StrategyRegistry, default_strategies
from sparring.sandbox.inprocess import InProcessRuntime
from sparring.scm.local import LocalScm
from sparring.verify.pipeline import VerificationPipeline

log = logging.getLogger(__name__)


@dataclass
class Container:
    settings: Settings
    store: EventStore
    projector: Projector
    bus: EventBus
    relay: OutboxRelay
    scm: Scm
    runtime: SandboxRuntime
    recon: Recon
    strategies: StrategyRegistry
    oracle: OracleChain
    fixers: FixerRegistry
    verifier: VerificationPipeline
    ratchet: Ratchet
    policy: PolicyEngine
    attestor: Attestor
    llm: LlmGateway

    def saga(self, bout_id: str | None = None) -> BoutSaga:
        return BoutSaga(self, bout_id)

    def close(self) -> None:
        self.store.close()
        self.projector.close()


def choose_llm(mode: str) -> LlmProvider | None:
    if mode == "off" or (mode == "auto" and not credentials_present()):
        return None
    try:
        return AnthropicProvider()
    except Exception as exc:
        if mode == "claude":
            raise
        log.warning("Claude is unavailable, running offline: %s", exc)
        return None


def build(
    settings: Settings | None = None, scm: Scm | None = None, llm: LlmProvider | None | str = "auto"
) -> Container:
    settings = settings or Settings()
    store = EventStore(settings.events_db)
    projector = Projector(settings.read_db)
    bus = EventBus()
    bus.subscribe("projector", IdempotentConsumer("projector", store, projector.handle))
    strategies = default_strategies()
    provider = choose_llm(settings.llm) if llm == "auto" else llm
    return Container(
        settings=settings,
        store=store,
        projector=projector,
        bus=bus,
        relay=OutboxRelay(store, bus),
        scm=scm or LocalScm(settings.targets_dir, settings.out_dir),
        runtime=InProcessRuntime(settings.scratch),
        recon=Recon(strategies),
        strategies=strategies,
        oracle=default_oracles(),
        fixers=default_fixers(),
        verifier=VerificationPipeline(),
        ratchet=Ratchet(timeout=settings.test_timeout),
        policy=select_policy(settings.policy),
        attestor=Attestor(settings.key_path),
        llm=LlmGateway(provider),
    )
