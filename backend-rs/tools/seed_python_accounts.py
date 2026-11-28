"""Write accounts through the Python backend's models, for the phase 2 gate's own check.

Accounts in every state an application holds (administrator with an authenticator, operator and viewer with
passkeys of each supported algorithm, including an older U2F key, an invitation not yet accepted, a deactivated
account) and the application settings with sealed secrets. `scripts/gate_accounts.sh` then copies them with
`guardian gate-accounts` and asks the Python API and the Rust service the same questions with
`guardian gate-compare`.

    MONGODB_URL=mongodb://localhost:27017 CREDENTIAL_ENCRYPTION_KEY=fixture-key-not-a-secret \\
        uv run --project ../backend python tools/seed_python_accounts.py guardian_accounts
"""

import asyncio
import os
import secrets
import sys
from datetime import UTC, datetime, timedelta

os.environ.setdefault("CREDENTIAL_ENCRYPTION_KEY", "fixture-key-not-a-secret")

import cbor2  # noqa: E402
from beanie import init_beanie  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa  # noqa: E402
from pymongo import AsyncMongoClient  # noqa: E402

from mist_config_guardian_backend.config import get_settings  # noqa: E402
from mist_config_guardian_backend.models import ApplicationConfiguration, User, document_models  # noqa: E402
from mist_config_guardian_backend.models.user import WebAuthnCredential  # noqa: E402
from mist_config_guardian_backend.security import webauthn as webauthn_security  # noqa: E402
from mist_config_guardian_backend.security.auth import hash_password  # noqa: E402
from mist_config_guardian_backend.security.credentials import CredentialVault  # noqa: E402

vault = CredentialVault(get_settings())
NOW = datetime.now(UTC)


def cose_es256() -> bytes:
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")})


def cose_ed25519() -> bytes:
    raw = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return cbor2.dumps({1: 1, 3: -8, -1: 6, -2: raw})


def cose_rs256() -> bytes:
    numbers = rsa.generate_private_key(65537, 2048).public_key().public_numbers()
    return cbor2.dumps({1: 3, 3: -257, -1: numbers.n.to_bytes(256, "big"), -2: numbers.e.to_bytes(3, "big")})


def u2f_raw() -> bytes:
    """The uncompressed point older U2F registrations stored instead of a COSE key."""
    return ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


async def main(name: str) -> None:
    client = AsyncMongoClient(os.environ.get("MONGODB_URL", "mongodb://localhost:27017"), tz_aware=True)
    await client.drop_database(name)
    await init_beanie(database=client[name], document_models=document_models())
    second_factor = User.model_fields["totp"].annotation.__args__[0]

    def account(email: str, role: str, **fields: object) -> User:
        return User(email=email, display_name=email.split("@")[0].title(),
                    password_hash=hash_password("gate password"), role=role, **fields)

    admin = account("admin@example.net", "administrator", last_login_at=NOW - timedelta(hours=2),
                    totp=second_factor(encrypted_secret=vault.encrypt_for_context("JBSWY3DPEHPK3PXP", context="totp-secret"),
                                       confirmed_at=NOW - timedelta(days=30), recovery_code_hashes=["a" * 64]))
    operator = account("operator@example.net", "operator")
    viewer = account("viewer@example.net", "viewer",
                     preferences={"timezone": "Europe/Paris", "clock": "12h", "landing_page": "changes"})
    invited = account("invited@example.net", "operator", status="invited", invited_by=None,
                      invitation_token_hash="b" * 64, invitation_expires_at=NOW + timedelta(days=2))
    gone = account("gone@example.net", "viewer", is_active=False, status="deactivated")
    for user in (admin, operator, viewer, invited, gone):
        user.password_hash = hash_password(secrets.token_urlsafe(32)) if user is invited else user.password_hash
        await user.insert()
    keys = [(operator, cose_es256(), "Laptop", "platform"), (operator, cose_ed25519(), "YubiKey", "security_key"),
            (viewer, cose_rs256(), "Windows Hello", "platform"), (viewer, u2f_raw(), "Old U2F key", "security_key")]
    for number, (user, key, label, kind) in enumerate(keys):
        await WebAuthnCredential(user_id=user.id, credential_id=webauthn_security.bytes_to_base64url(bytes([number]) * 16),
                                 public_key=webauthn_security.encode_public_key(key), sign_count=number, name=label,
                                 transports=["usb"] if kind == "security_key" else ["internal", "hybrid"],
                                 device_kind=kind, backed_up=kind == "platform",
                                 last_used_at=NOW - timedelta(days=number)).insert()
    await ApplicationConfiguration(
        key="global", impact_ai_enabled=True, impact_ai_base_url="https://ai.example.net/v1",
        impact_ai_model="model-1", encrypted_impact_ai_api_key=vault.encrypt_for_context("sk-gate-1234", context="impact-ai-api-key"),
        impact_ai_api_key_last_four="1234", smtp_enabled=True, smtp_host="mail.example.net", smtp_port=587,
        smtp_username="guardian", encrypted_smtp_password=vault.encrypt_for_context("smtp-pass", context="smtp-password"),
        smtp_password_last_four="pass",
        smtp_from_address="guardian@example.net").insert()
    await client.close()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
