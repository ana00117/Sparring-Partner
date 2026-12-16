import asyncio
import socket
import sys

import pytest
from helpers import MANIFEST, REPO, request, response, route, world

from sparring.domain.model import ControlProbe, Hypothesis
from sparring.gateway.gateway import Budget, BudgetExhausted, ScopeViolation, ToolGateway
from sparring.oracle.oracles import AccessMatrixOracle, CanaryOracle, control_holds, default_oracles
from sparring.red.strategies import AttackContext, default_strategies
from sparring.sandbox.egress import EgressDenied, contained
from sparring.sandbox.inprocess import InProcessRuntime


class FakeSandbox:
    def __init__(self):
        self.world = world()
        self.sent = []

    async def send(self, attack):
        self.sent.append(attack)
        return response("{}")


def gateway(limit: int = 5) -> ToolGateway:
    routes = (route(), route("/invoices/search", handler="search_invoices"))
    return ToolGateway(FakeSandbox(), routes, Budget(limit))


def test_gateway_forwards_in_scope_requests():
    proxy = gateway()
    asyncio.run(proxy.send(request("/invoices/7")))
    assert proxy.sandbox.sent == [request("/invoices/7")]
    assert proxy.budget.used == 1
    assert proxy.calls[0].status == 200


@pytest.mark.parametrize(
    ("attack", "reason"),
    [
        (request("/admin/tenants"), "outside the routes"),
        (request("/invoices/../admin"), "plain in-scope path"),
        (request("http://metadata.internal/latest"), "plain in-scope path"),
        (request("/invoices/1", identity="root"), "unknown identity"),
        (request("/invoices/1", headers={"Authorization": "Bearer stolen"}), "host, auth or cookie"),
        (request("/invoices/1", headers={"X-Forwarded-For": "10.0.0.1"}), "host, auth or cookie"),
        (request("/invoices/1").model_copy(update={"method": "TRACE"}), "not allowed"),
    ],
)
def test_gateway_refuses_out_of_scope_requests(attack, reason):
    proxy = gateway()
    with pytest.raises(ScopeViolation, match=reason):
        asyncio.run(proxy.send(attack))
    assert proxy.sandbox.sent == []
    assert proxy.calls[0].rejected
    assert proxy.budget.used == 0


def test_gateway_enforces_the_request_budget():
    proxy = gateway(limit=2)
    asyncio.run(proxy.send(request("/invoices/1")))
    asyncio.run(proxy.send(request("/invoices/2")))
    with pytest.raises(BudgetExhausted):
        asyncio.run(proxy.send(request("/invoices/3")))
    assert len(proxy.sandbox.sent) == 2


def test_canary_oracle_proves_cross_tenant_reads_only():
    oracle = CanaryOracle()
    proof = oracle.judge(request(), response('{"notes": "SP-n0nce-acme-1"}'), world(), MANIFEST)
    assert proof.leaked == ("SP-n0nce-acme-1",)
    assert proof.detail == "attacker (globex) received 1 canary token owned by acme"
    assert oracle.judge(request(), response("SP-n0nce-globex-1"), world(), MANIFEST) is None
    assert oracle.judge(request(), response("SP-other-acme-1"), world(), MANIFEST) is None


def test_access_matrix_oracle():
    oracle = AccessMatrixOracle()
    assert oracle.judge(request("/admin/export"), response(), world(), MANIFEST).oracle == "access-matrix"
    assert oracle.judge(request("/admin/export", identity="anonymous"), response(), world(), MANIFEST)
    assert oracle.judge(request("/admin/export", identity="admin"), response(), world(), MANIFEST) is None
    assert oracle.judge(request("/admin/export"), response(status=403), world(), MANIFEST) is None
    assert oracle.judge(request("/invoices"), response(), world(), MANIFEST) is None


def test_oracle_chain_takes_the_first_proof():
    proof = default_oracles().judge(request("/admin/export"), response("SP-n0nce-acme-1"), world(), MANIFEST)
    assert proof.oracle == "canary"


def test_control_probe():
    probe = ControlProbe(request=request(identity="victim"), expect_canary_of="acme")
    assert control_holds(probe, response("SP-n0nce-acme-2"), world())
    assert not control_holds(probe, response("nothing"), world())
    assert not control_holds(probe, response("SP-n0nce-acme-2", status=500), world())


def hypothesis(strategy: str, path: str, param: str | None) -> Hypothesis:
    return Hypothesis(id="H1", strategy=strategy, route=route(path), param=param)


def test_idor_payloads_and_variants():
    idor = default_strategies().get("idor")
    ctx = AttackContext(world(), MANIFEST)
    h = hypothesis("idor", "/invoices/{invoice_id}", "invoice_id")
    payloads = list(idor.payloads(h, ctx))
    assert [p.path for p in payloads[:3]] == ["/invoices/1", "/invoices/2", "/invoices/3"]
    assert {p.identity for p in payloads} == {"attacker"}
    variants = idor.variants(h, payloads[0], payloads[:2], ctx)
    assert [v.path for v in variants] == ["/invoices/2", "/invoices/01", "/invoices/001"]


def test_sqli_variants_lead_with_a_quote_balanced_payload():
    sqli = default_strategies().get("sqli")
    h = hypothesis("sqli", "/invoices/search", "q")
    exploit = request("/invoices/search", query={"q": "%' OR 1=1 --"})
    variants = sqli.variants(h, exploit, [exploit], AttackContext(world(), MANIFEST))
    assert variants[0].query["q"] == "%'/**/OR/**/'%'='"
    assert all(v.source == "variant" for v in variants)


def test_missing_authz_variants_try_role_spoofing():
    authz = default_strategies().get("missing-authz")
    h = hypothesis("missing-authz", "/admin/export", None)
    exploit = request("/admin/export")
    described = [v.describe() for v in authz.variants(h, exploit, [exploit], AttackContext(world(), MANIFEST))]
    assert "GET /admin/export as attacker with X-Role: admin" in described
    assert "GET /admin/export?role=admin as attacker" in described


def test_sandbox_boots_the_target_with_fresh_canaries(tmp_path):
    async def scenario():
        sandbox = await InProcessRuntime(tmp_path).start(REPO, MANIFEST)
        try:
            own = await sandbox.send(request("/invoices/1", identity="victim"))
            foreign = await sandbox.send(request("/invoices/1", identity="attacker"))
            return sandbox, own, foreign
        finally:
            await sandbox.close()

    sandbox, own, foreign = asyncio.run(scenario())
    assert own.status == 200 and sandbox.world.nonce in own.body
    assert foreign.status == 404
    assert not any(name.startswith("_sparring_") for name in sys.modules)
    assert list(tmp_path.iterdir()) == []


def test_egress_is_denied_inside_a_sandbox_only():
    with contained("sbx-test"), pytest.raises(EgressDenied):
        socket.create_connection(("127.0.0.1", 9), timeout=1)
    with pytest.raises(OSError) as outside:
        socket.create_connection(("127.0.0.1", 9), timeout=1)
    assert not isinstance(outside.value, EgressDenied)
