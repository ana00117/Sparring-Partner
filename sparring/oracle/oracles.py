"""Deterministic oracles. The LLM proposes attacks; only these classes decide whether one worked."""

from abc import ABC, abstractmethod

from sparring.domain.manifest import Manifest
from sparring.domain.model import AttackRequest, AttackResponse, ControlProbe, Proof, World


class Oracle(ABC):
    kind: str

    @abstractmethod
    def judge(
        self, request: AttackRequest, response: AttackResponse, world: World, manifest: Manifest
    ) -> Proof | None: ...


class CanaryOracle(Oracle):
    """Proves IDOR, BOLA and injection exfiltration: another tenant's canary token reached the caller."""

    kind = "canary"

    def judge(self, request: AttackRequest, response: AttackResponse, world: World, manifest: Manifest) -> Proof | None:
        leaked = world.foreign_canaries(request.identity, response.body)
        if not leaked:
            return None
        owners = sorted({tenant for tenant, tokens in world.canaries.items() if set(tokens) & set(leaked)})
        caller = world.tenant_of(request.identity) or "no tenant"
        tokens = "canary token" if len(leaked) == 1 else "canary tokens"
        detail = f"{request.identity} ({caller}) received {len(leaked)} {tokens} owned by {', '.join(owners)}"
        return Proof(oracle=self.kind, nonce=world.nonce, detail=detail, leaked=leaked)


class AccessMatrixOracle(Oracle):
    """Proves broken authorization: a protected route answered 2xx to a caller whose role is not allowed."""

    kind = "access-matrix"

    def judge(self, request: AttackRequest, response: AttackResponse, world: World, manifest: Manifest) -> Proof | None:
        rule = manifest.protected_by(request.path)
        if rule is None or not 200 <= response.status < 300:
            return None
        identity = world.identities.get(request.identity)
        role = identity.role if identity else "anonymous"
        if role in rule.roles:
            return None
        detail = (
            f"{request.identity} (role {role}) got {response.status} from {request.path}, "
            f"which the {rule.path} rule limits to {', '.join(rule.roles)}"
        )
        return Proof(oracle=self.kind, nonce=world.nonce, detail=detail)


class OracleChain:
    """Chain of responsibility: the first oracle that can prove the attempt wins, the rest are skipped."""

    def __init__(self, oracles: list[Oracle]):
        self.oracles = oracles

    def judge(self, request: AttackRequest, response: AttackResponse, world: World, manifest: Manifest) -> Proof | None:
        for oracle in self.oracles:
            proof = oracle.judge(request, response, world, manifest)
            if proof:
                return proof
        return None


def default_oracles() -> OracleChain:
    return OracleChain([CanaryOracle(), AccessMatrixOracle()])


def control_holds(probe: ControlProbe, response: AttackResponse, world: World) -> bool:
    if not 200 <= response.status < 300:
        return False
    if probe.expect_canary_of is None:
        return True
    return any(token in response.body for token in world.canaries.get(probe.expect_canary_of, ()))
