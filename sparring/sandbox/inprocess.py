import asyncio
import importlib
import importlib.util
import secrets
import sys
import time
import uuid
from pathlib import Path

import httpx2

from sparring.domain.manifest import Manifest
from sparring.domain.model import AttackRequest, AttackResponse, Identity, World

from .egress import contained

MAX_BODY = 20_000


class SandboxError(Exception):
    pass


class InProcessSandbox:
    egress = "denied"
    runtime = "in-process"

    def __init__(self, sandbox_id: str, app, world: World, alias: str, db_path: Path, timeout: float):
        self.id = sandbox_id
        self.world = world
        self._alias = alias
        self._db_path = db_path
        self._timeout = timeout
        transport = httpx2.ASGITransport(app=app, raise_app_exceptions=False)
        self._client = httpx2.AsyncClient(transport=transport, base_url=f"http://{sandbox_id}.sandbox.internal")

    async def send(self, request: AttackRequest) -> AttackResponse:
        headers = dict(request.headers)
        identity = self.world.identities.get(request.identity)
        if identity is not None:
            headers["Authorization"] = f"Bearer {identity.token}"
        started = time.perf_counter()
        with contained(self.id):
            async with asyncio.timeout(self._timeout):
                response = await self._client.request(
                    request.method, request.path, params=request.query or None, json=request.body, headers=headers
                )
        elapsed = (time.perf_counter() - started) * 1000
        return AttackResponse(status=response.status_code, body=response.text[:MAX_BODY], elapsed_ms=round(elapsed, 2))

    async def close(self) -> None:
        await self._client.aclose()
        _unload(self._alias)
        for suffix in ("", "-wal", "-shm", "-journal"):
            Path(f"{self._db_path}{suffix}").unlink(missing_ok=True)


class InProcessRuntime:
    """Boots the target app from a workspace inside this process, with its own module namespace and database.

    Requests go over an in-memory ASGI transport, so the sandbox has no socket to anything. Each sandbox gets a
    fresh nonce, which is baked into every canary token it seeds.
    """

    name = "in-process"

    def __init__(self, scratch: Path, request_timeout: float = 5.0):
        self._scratch = scratch
        self._timeout = request_timeout

    async def start(self, workspace: Path, manifest: Manifest) -> InProcessSandbox:
        sandbox_id = f"sbx-{uuid.uuid4().hex[:10]}"
        nonce = secrets.token_hex(4)
        alias = f"_sparring_{sandbox_id.replace('-', '_')}"
        self._scratch.mkdir(parents=True, exist_ok=True)
        db_path = self._scratch / f"{sandbox_id}.db"
        try:
            with contained(sandbox_id):
                _load_package(workspace / manifest.package, alias)
                seed = _resolve(manifest.seed, manifest.package, alias)
                factory = _resolve(manifest.factory, manifest.package, alias)
                raw = seed(str(db_path), nonce)
                app = factory(str(db_path))
            world = _world(raw, nonce)
        except Exception as exc:
            _unload(alias)
            raise SandboxError(f"target failed to boot: {exc}") from exc
        return InProcessSandbox(sandbox_id, app, world, alias, db_path, self._timeout)


def _load_package(package_dir: Path, alias: str) -> None:
    init = package_dir / "__init__.py"
    if not init.is_file():
        raise SandboxError(f"{package_dir} is not a Python package")
    spec = importlib.util.spec_from_file_location(alias, init, submodule_search_locations=[str(package_dir)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)


def _unload(alias: str) -> None:
    for name in [m for m in sys.modules if m == alias or m.startswith(alias + ".")]:
        del sys.modules[name]


def _resolve(reference: str, package: str, alias: str):
    module_name, _, attribute = reference.partition(":")
    if module_name != package and not module_name.startswith(package + "."):
        raise SandboxError(f"{reference} is outside the target package {package}")
    module = importlib.import_module(alias + module_name[len(package) :])
    return getattr(module, attribute)


def _world(raw: dict, nonce: str) -> World:
    world = World(
        nonce=nonce,
        identities={name: Identity(**data) for name, data in raw["identities"].items()},
        canaries={tenant: tuple(tokens) for tenant, tokens in raw["canaries"].items()},
    )
    for tokens in world.canaries.values():
        for token in tokens:
            if nonce not in token:
                raise SandboxError(f"canary {token} does not carry the sandbox nonce")
    if len(world.canaries) < 2:
        raise SandboxError("the seed must create at least two tenants")
    missing = {"attacker", "victim"} - world.identities.keys()
    if missing:
        raise SandboxError(f"the seed must return identities named {', '.join(sorted(missing))}")
    return world
