"""HTTP edge: the GitHub webhook (write side) and a read-only JSON API over the projections (read side)."""

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path

import httpx2
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from sparring import __version__
from sparring.config import Settings
from sparring.container import Container, build
from sparring.orchestrator.runner import BoutRunner
from sparring.scm.github import GitHubApp, GitHubScm, RoutingScm
from sparring.scm.local import LocalScm

from .webhook import to_bout_request, verify_signature


def github_from_env() -> GitHubScm | None:
    app_id = os.environ.get("SPARRING_GITHUB_APP_ID")
    key_path = os.environ.get("SPARRING_GITHUB_PRIVATE_KEY")
    if not (app_id and key_path):
        return None
    client = httpx2.AsyncClient(timeout=30)
    return GitHubScm(GitHubApp(app_id, Path(key_path).read_text(), client), client)


def create_app(container: Container | None = None) -> FastAPI:
    if container is None:
        settings = Settings()
        container = build(settings, scm=RoutingScm(LocalScm(settings.targets_dir, settings.out_dir), github_from_env()))
    settings = container.settings
    scm = container.scm
    local = scm.local if isinstance(scm, RoutingScm) else scm if isinstance(scm, LocalScm) else None
    github = scm.github if isinstance(scm, RoutingScm) else None
    runner = BoutRunner(container, settings.workers, settings.per_installation)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await runner.start()
        await container.relay.drain()
        yield
        await runner.stop()

    app = FastAPI(title="Sparring Partner", version=__version__, lifespan=lifespan)
    app.state.container = container
    app.state.runner = runner

    @app.get("/")
    def index():
        return {"name": "Sparring Partner", "version": __version__, "api": "/docs", "health": "/api/health"}

    @app.post("/webhooks/github", status_code=202)
    async def github_webhook(
        request: Request,
        x_github_event: str = Header(default=""),
        x_github_delivery: str = Header(default=""),
        x_hub_signature_256: str | None = Header(default=None),
    ):
        if not settings.webhook_secret:
            raise HTTPException(status_code=503, detail="SPARRING_WEBHOOK_SECRET is not set")
        body = await request.body()
        if not verify_signature(settings.webhook_secret, body, x_hub_signature_256):
            raise HTTPException(status_code=401, detail="Signature does not match")
        if not x_github_delivery:
            raise HTTPException(status_code=400, detail="Missing X-GitHub-Delivery")
        if not container.store.remember("github-webhook", x_github_delivery):
            return JSONResponse({"status": "duplicate"}, status_code=200)
        if x_github_event == "ping":
            return JSONResponse({"status": "pong"}, status_code=200)
        if x_github_event != "pull_request":
            return {"status": "ignored", "reason": f"{x_github_event or 'unknown'} events are not handled"}
        try:
            bout = to_bout_request(json.loads(body), settings.max_rounds)
        except (KeyError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=f"Malformed pull_request payload: {exc}") from exc
        if bout is None:
            return {"status": "ignored", "reason": "this pull_request action does not start a bout"}
        if not bout.repo.startswith("local/") and github is None:
            raise HTTPException(status_code=503, detail="No GitHub App is configured")
        return {"status": "queued", "bout_id": runner.submit(bout)}

    @app.post("/api/scenarios/{scenario_id}/bouts", status_code=202)
    def run_scenario(scenario_id: str):
        if local is None:
            raise HTTPException(status_code=404, detail="Local scenarios are not enabled")
        try:
            request = local.scenario(scenario_id).request(settings.max_rounds)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"status": "queued", "bout_id": runner.submit(request)}

    @app.get("/api/scenarios")
    def scenarios():
        if local is None:
            return []
        return [
            {"id": s.id, "number": s.number, "title": s.title, "author": s.author, "expect": s.expect}
            for s in local.scenarios()
        ]

    @app.get("/api/health")
    def health():
        return {
            "status": "ok",
            "queue_depth": runner.depth,
            "running": runner.running,
            "policy": f"{container.policy.name}@{container.policy.version}",
            "llm": container.llm.provider.name if container.llm.enabled else "offline",
            "github": github is not None,
        }

    @app.get("/api/bouts")
    def bouts(limit: int = 50):
        return container.projector.bouts(limit)

    @app.get("/api/bouts/{bout_id}")
    def bout(bout_id: str):
        summary = container.projector.bout(bout_id)
        if summary is None:
            raise HTTPException(status_code=404, detail="Unknown bout")
        return {"summary": summary, "findings": container.projector.findings(bout_id)}

    @app.get("/api/bouts/{bout_id}/events")
    def bout_events(bout_id: str):
        records = container.store.read_stream(bout_id)
        if not records:
            raise HTTPException(status_code=404, detail="Unknown bout")
        return [record.cloudevent() for record in records]

    @app.get("/api/ratchet")
    def ratchet(repo: str | None = None):
        return container.projector.ratchet(repo)

    @app.get("/api/audit")
    def audit():
        report = container.store.verify_chain()
        return {"intact": report.ok, "events": report.events, "head": report.head, "broken_at": report.broken_at}

    return app
