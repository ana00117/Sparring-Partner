"""Anti-corruption layer for GitHub webhooks: verify, then translate the payload into a domain event."""

import hashlib
import hmac

from sparring.domain.events import BoutRequested
from sparring.domain.model import AuthorKind

PR_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}


def signature(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not secret or not header:
        return False
    return hmac.compare_digest(signature(secret, body), header)


def author_kind(user: dict) -> AuthorKind:
    login = user.get("login", "")
    return AuthorKind.AGENT if user.get("type") == "Bot" or login.endswith("[bot]") else AuthorKind.HUMAN


def to_bout_request(payload: dict, max_rounds: int = 3) -> BoutRequested | None:
    if payload.get("action") not in PR_ACTIONS:
        return None
    pr = payload["pull_request"]
    if pr.get("draft"):
        return None
    user = pr.get("user", {})
    return BoutRequested(
        repo=payload["repository"]["full_name"],
        pr_number=int(pr["number"]),
        head_ref=pr["head"]["ref"],
        head_sha=pr["head"]["sha"],
        base_sha=pr["base"]["sha"],
        title=str(pr.get("title", ""))[:200],
        author=user.get("login", "unknown"),
        author_kind=author_kind(user),
        installation=str(payload.get("installation", {}).get("id", "local")),
        max_rounds=max_rounds,
    )
