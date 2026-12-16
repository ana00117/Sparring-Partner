import asyncio
import base64
import io
import json
import tarfile

import httpx2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from helpers import bout_requested

from sparring.domain.model import AuthorKind
from sparring.scm.github import GitHubApp, GitHubScm, RoutingScm
from sparring.service.webhook import signature, to_bout_request, verify_signature

PRIVATE_KEY = (
    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    .private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    .decode()
)


def remote_request():
    return bout_requested().model_copy(update={"repo": "acme/invoicely", "installation": "42"})


class FakeGitHub:
    def __init__(self, failures: int = 0):
        self.failures = failures
        self.calls = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.calls.append((request.method, request.url.path, request.headers.get("Authorization", "")))
        if request.url.path.endswith("/access_tokens"):
            return httpx2.Response(201, json={"token": "ghs_installation"})
        if self.failures:
            self.failures -= 1
            return httpx2.Response(502)
        if request.url.path.endswith("/check-runs"):
            return httpx2.Response(201, json={"id": 99})
        if "/tarball/" in request.url.path:
            return httpx2.Response(200, content=tarball({"acme-invoicely-abc/app.py": "print('hi')\n"}))
        return httpx2.Response(200, json={})


def tarball(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def adapter(fake: FakeGitHub) -> GitHubScm:
    client = httpx2.AsyncClient(transport=httpx2.MockTransport(fake))
    return GitHubScm(GitHubApp("1234", PRIVATE_KEY, client), client, backoff=0)


def jwt_part(part: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def test_app_jwt_is_rs256_and_short_lived():
    app = GitHubApp("1234", PRIVATE_KEY, httpx2.AsyncClient(), clock=lambda: 1_000_000)
    header, claims, _ = app.jwt().split(".")
    assert jwt_part(header)["alg"] == "RS256"
    assert jwt_part(claims) == {"iat": 999_940, "exp": 1_000_540, "iss": "1234"}


def test_check_run_and_comment_use_an_installation_token():
    fake = FakeGitHub()
    scm = adapter(fake)
    request = remote_request()

    async def flow():
        check = await scm.start_check(request)
        await scm.complete_check(request, check, "failure", "Blocked", "F1 is proven")
        await scm.post_comment(request, "body")
        return check

    assert asyncio.run(flow()) == "99"
    paths = [(method, path) for method, path, _ in fake.calls]
    assert paths == [
        ("POST", "/app/installations/42/access_tokens"),
        ("POST", "/repos/acme/invoicely/check-runs"),
        ("PATCH", "/repos/acme/invoicely/check-runs/99"),
        ("POST", "/repos/acme/invoicely/issues/7/comments"),
    ]
    assert all(auth == "Bearer ghs_installation" for _, _, auth in fake.calls[1:])


def test_transient_errors_are_retried():
    fake = FakeGitHub(failures=2)
    assert asyncio.run(adapter(fake).start_check(remote_request())) == "99"
    assert [path for _, path, _ in fake.calls].count("/repos/acme/invoicely/check-runs") == 3


def test_persistent_errors_surface():
    with pytest.raises(httpx2.HTTPStatusError):
        asyncio.run(adapter(FakeGitHub(failures=5)).start_check(remote_request()))


def test_checkout_strips_the_tarball_prefix(tmp_path):
    checkout = asyncio.run(adapter(FakeGitHub()).checkout(remote_request(), tmp_path))
    assert (checkout.head / "app.py").read_text() == "print('hi')\n"
    assert (checkout.base / "app.py").is_file()


def test_routing_keeps_local_repos_local():
    routing = RoutingScm(local="local adapter", github=None)
    assert routing._pick(bout_requested()) == "local adapter"
    with pytest.raises(RuntimeError, match="no GitHub App"):
        routing._pick(remote_request())


def payload(action="opened", draft=False, login="octocat", kind="User") -> dict:
    return {
        "action": action,
        "installation": {"id": 42},
        "repository": {"full_name": "acme/invoicely"},
        "pull_request": {
            "number": 7,
            "title": "Add search",
            "draft": draft,
            "user": {"login": login, "type": kind},
            "head": {"ref": "feature", "sha": "a" * 40},
            "base": {"sha": "b" * 40},
        },
    }


def test_webhook_translation():
    request = to_bout_request(payload(), max_rounds=2)
    assert (request.repo, request.pr_number, request.installation, request.max_rounds) == ("acme/invoicely", 7, "42", 2)
    assert request.author_kind is AuthorKind.HUMAN
    assert to_bout_request(payload(login="devin-ai[bot]")).author_kind is AuthorKind.AGENT
    assert to_bout_request(payload(kind="Bot")).author_kind is AuthorKind.AGENT
    assert to_bout_request(payload(action="closed")) is None
    assert to_bout_request(payload(draft=True)) is None


def test_webhook_signature():
    body = b'{"zen": "Keep it logically awesome."}'
    assert verify_signature("s3cret", body, signature("s3cret", body))
    assert not verify_signature("s3cret", body, signature("other", body))
    assert not verify_signature("s3cret", body, None)
    assert not verify_signature("", body, signature("", body))
