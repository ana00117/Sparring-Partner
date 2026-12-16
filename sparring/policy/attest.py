"""Signed bout attestations: an in-toto Statement in a DSSE envelope, signed with Ed25519.

This is the same envelope format cosign produces, so the predicate can move to Sigstore keyless signing
without changing what consumers verify.
"""

import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://sparring-partner.dev/attestation/bout/v1"


class AttestationError(Exception):
    pass


def pae(payload_type: str, payload: bytes) -> bytes:
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def _canonical(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def envelope_digest(envelope: dict) -> str:
    return "sha256:" + hashlib.sha256(_canonical(envelope)).hexdigest()


def key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


class Attestor:
    def __init__(self, key_path: Path):
        self.key_path = key_path
        self._key = self._load_or_create()

    def _load_or_create(self) -> Ed25519PrivateKey:
        if self.key_path.is_file():
            key = serialization.load_pem_private_key(self.key_path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise AttestationError(f"{self.key_path} is not an Ed25519 key")
            return key
        key = Ed25519PrivateKey.generate()
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        self.key_path.write_bytes(pem)
        self.key_path.chmod(0o600)
        return key

    @property
    def public_key_pem(self) -> str:
        public = self._key.public_key()
        return public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def attest(self, subject: str, commit: str, predicate: dict) -> dict:
        statement = {
            "_type": STATEMENT_TYPE,
            "subject": [{"name": subject, "digest": {"sha1": commit}}],
            "predicateType": PREDICATE_TYPE,
            "predicate": predicate,
        }
        payload = _canonical(statement)
        signature = self._key.sign(pae(PAYLOAD_TYPE, payload))
        return {
            "payloadType": PAYLOAD_TYPE,
            "payload": base64.b64encode(payload).decode(),
            "signatures": [{"keyid": key_id(self._key.public_key()), "sig": base64.b64encode(signature).decode()}],
        }


def verify_envelope(envelope: dict, public_key_pem: str) -> dict:
    public = serialization.load_pem_public_key(public_key_pem.encode())
    if not isinstance(public, Ed25519PublicKey):
        raise AttestationError("the public key is not Ed25519")
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        raise AttestationError("unexpected payload type")
    payload = base64.b64decode(envelope["payload"])
    expected = key_id(public)
    for signature in envelope.get("signatures", []):
        if signature.get("keyid") != expected:
            continue
        try:
            public.verify(base64.b64decode(signature["sig"]), pae(PAYLOAD_TYPE, payload))
        except Exception as exc:
            raise AttestationError("signature does not match the payload") from exc
        statement = json.loads(payload)
        if statement.get("_type") != STATEMENT_TYPE or statement.get("predicateType") != PREDICATE_TYPE:
            raise AttestationError("payload is not a Sparring Partner bout statement")
        return statement
    raise AttestationError("no signature from this key")
