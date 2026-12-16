import asyncio
import base64
import io
import json
import random
import tarfile
import time
from pathlib import Path

import httpx2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from sparring.domain.events import BoutRequested
from sparring.domain.ports import Checkout

API = "https://api.github.com"
RETRYABLE = {429, 500, 502, 503, 504}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class GitHubApp:
    """Authenticates as a GitHub App and mints short-lived, repo-scoped installation tokens. No PATs."""

    def __init__(self, app_id: str, private_key_pem: str, client: httpx2.AsyncClient, clock=time.time):
        self.app_id = app_id
        self._key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
        self._client = client
        self._clock = clock
        self._tokens: dict[str, tuple[str, float]] = {}

    def jwt(self) -> str:
        now = int(self._clock())
        header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
        claims = _b64url(json.dumps({"iat": now - 60, "exp": now + 540, "iss": self.app_id}).encode())
        signature = self._key.sign(f"{header}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{header}.{claims}.{_b64url(signature)}"

    async def token(self, installation: str) -> str:
        cached = self._tokens.get(installation)
        if cached and cached[1] > self._clock() + 60:
            return cached[0]
        response = await self._client.post(
            f"{API}/app/installations/{installation}/access_tokens",
            headers={"Authorization": f"Bearer {self.jwt()}", "Accept": "application/vnd.github+json"},
        )
        response.raise_for_status()
        token = response.json()["token"]
        self._tokens[installation] = (token, self._clock() + 3300)
        return token


class GitHubScm:
    """SCM adapter for GitHub. Translates domain calls into REST calls at the edge, so nothing inside the
    domain knows what a check run payload looks like."""

    def __init__(self, app: GitHubApp, client: httpx2.AsyncClient, attempts: int = 3, backoff: float = 0.5):
        self._app = app
        self._client = client
        self._attempts = attempts
        self._backoff = backoff

    async def _call(self, request: BoutRequested, method: str, path: str, **kwargs) -> httpx2.Response:
        token = await self._app.token(request.installation)
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
        headers.update(kwargs.pop("headers", {}))
        for attempt in range(1, self._attempts + 1):
            try:
                response = await self._client.request(method, f"{API}{path}", headers=headers, **kwargs)
            except httpx2.TransportError:
                if attempt == self._attempts:
                    raise
            else:
                if response.status_code not in RETRYABLE or attempt == self._attempts:
                    response.raise_for_status()
                    return response
            await asyncio.sleep(random.uniform(0, self._backoff * 2**attempt))

    async def checkout(self, request: BoutRequested, into: Path) -> Checkout:
        base = await self._download(request, request.base_sha, into / "base")
        head = await self._download(request, request.head_sha, into / "head")
        return Checkout(base=base, head=head)

    async def _download(self, request: BoutRequested, sha: str, target: Path) -> Path:
        response = await self._call(request, "GET", f"/repos/{request.repo}/tarball/{sha}", follow_redirects=True)
        target.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(response.content), mode="r:gz") as archive:
            for member in archive.getmembers():
                _, _, inner = member.name.partition("/")
                if not inner:
                    continue
                member.name = inner
                archive.extract(member, target, filter="data")
        return target

    async def start_check(self, request: BoutRequested) -> str:
        response = await self._call(
            request,
            "POST",
            f"/repos/{request.repo}/check-runs",
            json={"name": "sparring/bout", "head_sha": request.head_sha, "status": "in_progress"},
        )
        return str(response.json()["id"])

    async def complete_check(
        self, request: BoutRequested, check_id: str, conclusion: str, title: str, summary: str
    ) -> None:
        await self._call(
            request,
            "PATCH",
            f"/repos/{request.repo}/check-runs/{check_id}",
            json={"status": "completed", "conclusion": conclusion, "output": {"title": title, "summary": summary}},
        )

    async def post_comment(self, request: BoutRequested, body: str) -> None:
        await self._call(
            request, "POST", f"/repos/{request.repo}/issues/{request.pr_number}/comments", json={"body": body}
        )


class RoutingScm:
    """Sends local demo repos to the local adapter and everything else to GitHub."""

    def __init__(self, local, github: GitHubScm | None):
        self.local = local
        self.github = github

    def _pick(self, request: BoutRequested):
        if request.repo.startswith("local/"):
            return self.local
        if self.github is None:
            raise RuntimeError("no GitHub App is configured for remote repositories")
        return self.github

    async def checkout(self, request: BoutRequested, into: Path) -> Checkout:
        return await self._pick(request).checkout(request, into)

    async def start_check(self, request: BoutRequested) -> str:
        return await self._pick(request).start_check(request)

    async def complete_check(
        self, request: BoutRequested, check_id: str, conclusion: str, title: str, summary: str
    ) -> None:
        await self._pick(request).complete_check(request, check_id, conclusion, title, summary)

    async def post_comment(self, request: BoutRequested, body: str) -> None:
        await self._pick(request).post_comment(request, body)
