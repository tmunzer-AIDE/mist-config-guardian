"""Run the Python API over scripted request scenarios and write what it answered, for the Rust API test.

Run from backend-rs/ with the Python backend's environment and a MongoDB it may write to:

    MONGODB_URL=mongodb://localhost:27017 uv run --project ../backend python tools/gen_api.py OUT_DIR

Each scenario is a list of steps against a fresh database: send a request as one of several browser clients (each
keeps its own cookies), insert documents, move stored clocks into the past, or mint a bearer token. Every response is
recorded in a form free of generated identifiers, random tokens and clocks, and so is the database after the last
step. The Rust test sends the same requests to its own router and database, and must record the same thing.

What the normalized form keeps: status codes, the JSON bodies with their field order, the headers a browser acts on
(cookies with their attributes, authentication challenges, retry hints, CORS), how far each timestamp lies from the
start of the scenario in minutes, the shape of each timestamp, which stored digest belongs to which token, the
claims of every signed token, and the parameters of every password hash.
"""

import asyncio
import base64
import datetime as dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path

SECRET_KEY = "api-test-secret-key-not-a-secret-but-long-enough-for-hs256-0123456789"
# The settings both backends run the scenarios under; written into the fixture for the Rust test.
ENVIRONMENT = {
    "CREDENTIAL_ENCRYPTION_KEY": "api-test-key-not-a-secret",
    "SECRET_KEY": SECRET_KEY,
    "BOOTSTRAP_ADMIN_TOKEN": "bootstrap-token-not-a-secret",
    "ENVIRONMENT": "test",
    "GUARDIAN_ENABLED": "false",
    "CORS_ORIGINS": "http://localhost:4200,https://guardian.example.net",
}
os.environ.update(ENVIRONMENT)

import cbor2  # noqa: E402
import httpx  # noqa: E402
import jwt  # noqa: E402
import pyotp  # noqa: E402
from beanie import init_beanie  # noqa: E402
from bson import ObjectId, json_util  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding  # noqa: E402
from pymongo import AsyncMongoClient  # noqa: E402

from mist_config_guardian_backend.main import create_app  # noqa: E402
from mist_config_guardian_backend.config import get_settings  # noqa: E402
from mist_config_guardian_backend.models import document_models  # noqa: E402
from mist_config_guardian_backend.security.auth import hash_password  # noqa: E402
from mist_config_guardian_backend.security.credentials import CredentialVault  # noqa: E402
from mist_config_guardian_backend.security.totp import normalize_recovery_code  # noqa: E402

sys.path.insert(0, str(Path(__file__).parent))
from api_scenarios import SCENARIOS  # noqa: E402

DUMPED = [
    "users",
    "user_sessions",
    "throttle_buckets",
    "login_challenges",
    "pending_totp_enrollments",
    "webauthn_challenges",
    "webauthn_credentials",
]
USER_AGENT = "guardian-api-test/1"
RECORDED_HEADERS = [
    "content-type",
    "www-authenticate",
    "retry-after",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-max-age",
    "access-control-expose-headers",
    "vary",
    "allow",
]

OID = re.compile(r"^[0-9a-f]{24}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ARGON2 = re.compile(r"^(\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$)[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$")
# Pydantic's form of an aware UTC datetime: microseconds only when there are any.
ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{6})?(Z|\+00:00)$")
# The seconds left in a throttle window, which depend on when the request lands inside it.
WINDOW = re.compile(r"^Too many attempts; try again in (\d+) seconds$")


class Normalizer:
    """Labels by first appearance, so two runs that generate different values in the same order agree."""

    def __init__(self, start: dt.datetime) -> None:
        self.start = start
        self.first_step = pyotp.TOTP("A" * 32).timecode(start)
        self.ids: dict[str, str] = {}
        self.secrets: dict[str, str] = {}
        self.digests: dict[str, str] = {}

    def secret(self, value: str, kind: str) -> str:
        if value not in self.secrets:
            label = f"{kind}#{len({v for v in self.secrets.values() if v.startswith(kind + '#')}) + 1}"
            self.secrets[value] = label
            # A recovery code is stored as the digest of its normalized form.
            digested = normalize_recovery_code(value) if kind == "recovery" else value
            self.digests[hashlib.sha256(digested.encode()).hexdigest()] = label
            # A WebAuthn challenge is stored in padded base64.
            if kind == "challenge":
                self.secrets[value + "=" * (-len(value) % 4)] = label
        return self.secrets[value]

    def step(self, value: object) -> object:
        """An authenticator time step, which depends on the clock: whether it is one the scenario could use."""
        current = pyotp.TOTP("A" * 32).timecode(dt.datetime.now(dt.UTC))
        if isinstance(value, int) and self.first_step - 2 <= value <= current + 2:
            return "<step>"
        return value

    def minutes(self, moment: dt.datetime) -> int:
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=dt.UTC)
        return round((moment - self.start).total_seconds() / 60)

    def value(self, value: object) -> object:
        if isinstance(value, dict):
            return {
                key: self.step(item) if key == "totp_last_used_step" else self.value(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [self.value(item) for item in value]
        if isinstance(value, ObjectId):
            return self.oid(str(value))
        if isinstance(value, dt.datetime):
            return f"<date {self.minutes(value)}m>"
        if isinstance(value, str):
            return self.string(value)
        return value

    def oid(self, text: str) -> str:
        return self.ids.setdefault(text, f"id{len(self.ids) + 1}")

    def string(self, text: str) -> object:
        if text in self.secrets:
            return self.secrets[text]
        if text.startswith("<svg"):
            return "<svg>"
        if text.startswith("otpauth://"):
            for value, label in self.secrets.items():
                if label.startswith("totp_secret#"):
                    text = text.replace(value, label)
            return text
        if OID.match(text):
            return self.oid(text)
        if HEX64.match(text):
            return f"sha256({self.digests[text]})" if text in self.digests else "<sha256>"
        if match := ARGON2.match(text):
            return f"{match.group(1)}<salt>$<hash>"
        if text.startswith("v1:"):
            return "<sealed>"
        if match := ISO.match(text):
            moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
            return f"<iso {self.minutes(moment)}m {match.group(2)}>"
        if (match := WINDOW.match(text)) and 800 <= int(match.group(1)) <= 900:
            return "Too many attempts; try again in <window> seconds"
        if text.count(".") == 2 and text.startswith("eyJ"):
            return self.token(text)
        return text

    def token(self, text: str) -> object:
        header = json.loads(base64.urlsafe_b64decode(text.split(".")[0] + "=="))
        claims = jwt.decode(text, options={"verify_signature": False})
        normalized: dict[str, object] = {}
        for key, item in claims.items():
            if key in {"iat", "exp", "nbf"}:
                normalized[key] = f"<epoch {self.minutes(dt.datetime.fromtimestamp(item, dt.UTC))}m>"
            elif key == "jti" or (key == "sub" and claims.get("aud") == "webauthn-challenge"):
                normalized[key] = self.secret(item, "handle")
            else:
                normalized[key] = self.value(item)
        valid = True
        try:
            jwt.decode(text, SECRET_KEY, algorithms=["HS256"], options={"verify_aud": False, "verify_exp": False})
        except jwt.InvalidTokenError:
            valid = False
        return {"jwt": header, "claims": normalized, "signed_with_secret_key": valid}

    def cookie(self, header: str) -> dict[str, object]:
        first, *attributes = [part.strip() for part in header.split(";")]
        name, _, value = first.partition("=")
        parsed: dict[str, object] = {}
        for attribute in attributes:
            key, _, item = attribute.partition("=")
            key = key.lower()
            if key == "expires" and item != "Thu, 01 Jan 1970 00:00:00 GMT":
                item = "<date>"
            parsed[key] = item if item else True
        shown = value if value in {"", '""'} else self.secret(value, name)
        return {"name": name, "value": shown, "attributes": dict(sorted(parsed.items()))}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def passkey(step: dict, variables: dict[str, object]) -> dict:
    """What a software authenticator answers to WebAuthn options: an attestation, or an assertion."""
    options = resolve(step["options"], variables)
    create = step["ceremony"] == "create"
    key = step["key"]
    if key["kind"] == "es256":
        private = ec.derive_private_key(int(key["private"], 16), ec.SECP256R1())
        numbers = private.public_key().public_numbers()
        cose = {1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")}
        def sign(data: bytes) -> bytes:
            return private.sign(data, ec.ECDSA(hashes.SHA256()))
    elif key["kind"] == "ed25519":
        private = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key["private"]))
        raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        cose = {1: 1, 3: -8, -1: 6, -2: raw}
        sign = private.sign
    else:
        private = serialization.load_pem_private_key(key["private"].encode(), password=None)
        numbers = private.public_key().public_numbers()
        cose = {1: 3, 3: -257, -1: numbers.n.to_bytes(256, "big"), -2: numbers.e.to_bytes(3, "big")}
        def sign(data: bytes) -> bytes:
            return private.sign(data, padding.PKCS1v15(), hashes.SHA256())
    client_data = json.dumps(
        {
            "type": step.get("type", "webauthn.create" if create else "webauthn.get"),
            "challenge": step.get("challenge", options["challenge"]),
            "origin": step.get("origin", "http://localhost:4200"),
            "crossOrigin": False,
        },
        separators=(",", ":"),
    ).encode()
    rp_id = step.get("rp_id", options["rp"]["id"] if create else options["rpId"])
    flags = 1 | (4 if step.get("uv", True) else 0) | (8 if step.get("be") else 0) | (16 if step.get("bs") else 0)
    credential_id = base64.urlsafe_b64decode(step["credential_id"] + "==")
    auth_data = hashlib.sha256(rp_id.encode()).digest()
    auth_data += bytes([flags | (64 if create else 0)]) + step.get("sign_count", 0).to_bytes(4, "big")
    if create:
        auth_data += bytes(16) + len(credential_id).to_bytes(2, "big") + credential_id + cbor2.dumps(cose)
    signed = auth_data + hashlib.sha256(client_data).digest()
    signature = sign(signed + b"tampered" if step.get("tamper") else signed)
    credential: dict[str, object] = {"id": step["credential_id"], "rawId": step["credential_id"], "type": "public-key"}
    if create:
        statement: dict[str, object] = {}
        attesting = step.get("attestation_key")
        if attesting:
            certifier = ec.derive_private_key(int(attesting["private"], 16), ec.SECP256R1())
            certificate = bytes.fromhex(attesting["certificate"])
        if step.get("fmt") == "packed" and attesting:
            statement = {"alg": -7, "sig": certifier.sign(signed, ec.ECDSA(hashes.SHA256())), "x5c": [certificate]}
        elif step.get("fmt") == "packed":
            statement = {"alg": cose[3], "sig": signature}
        elif step.get("fmt") == "fido-u2f":
            u2f = (b"\x00" + auth_data[:32] + hashlib.sha256(client_data).digest() + credential_id + b"\x04"
                   + cose[-2] + cose.get(-3, b""))
            statement = {"sig": certifier.sign(u2f + (b"tampered" if step.get("tamper") else b""),
                                               ec.ECDSA(hashes.SHA256())), "x5c": [certificate]}
        attestation = cbor2.dumps({"fmt": step.get("fmt", "none"), "attStmt": statement, "authData": auth_data})
        credential["response"] = {
            "clientDataJSON": b64url(client_data),
            "attestationObject": b64url(attestation),
            "transports": step.get("transports", ["internal", "hybrid"]),
        }
    else:
        credential["response"] = {
            "clientDataJSON": b64url(client_data),
            "authenticatorData": b64url(auth_data),
            "signature": b64url(signature),
        }
    if "attachment" in step:
        credential["authenticatorAttachment"] = step["attachment"]
    return credential


def resolve(value: object, variables: dict[str, object]) -> object:
    """Replace {"$var": name} and "{name}" placeholders with what earlier steps saved."""
    if isinstance(value, dict):
        if set(value) == {"$var"}:
            return variables[value["$var"]]
        return {key: resolve(item, variables) for key, item in value.items()}
    if isinstance(value, list):
        return [resolve(item, variables) for item in value]
    if isinstance(value, str) and "{" in value:
        return re.sub(r"\{(\w+)\}", lambda m: str(variables[m.group(1)]), value)
    return value


def materialize(value: object, now: dt.datetime) -> object:
    """Turn the extended JSON of an insert step into BSON values, with {"$now": minutes} relative to the run."""
    if isinstance(value, dict):
        if set(value) == {"$now"}:
            return now + dt.timedelta(minutes=value["$now"])
        if set(value) == {"$oid"}:
            return ObjectId(value["$oid"])
        return {key: materialize(item, now) for key, item in value.items()}
    if isinstance(value, list):
        return [materialize(item, now) for item in value]
    return value


def path_get(document: object, path: str) -> object:
    for part in path.split("."):
        document = document[int(part)] if isinstance(document, list) else document[part]
    return document


class Client:
    """One browser: its cookies, sent back as a browser would."""

    def __init__(self) -> None:
        self.cookies: dict[str, str] = {}

    def absorb(self, headers: list[str]) -> None:
        for header in headers:
            first, *attributes = [part.strip() for part in header.split(";")]
            name, _, value = first.partition("=")
            removed = any(a.lower() == "max-age=0" for a in attributes)
            if removed:
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value


async def run_scenario(app: object, database: object, scenario: dict) -> dict:
    start = dt.datetime.now(dt.UTC)
    norm = Normalizer(start)
    clients: dict[str, Client] = {}
    variables: dict[str, object] = {}
    results: list[object] = []
    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 123), raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
        for step in scenario["steps"]:
            op = step["op"]
            now = dt.datetime.now(dt.UTC)
            if op == "insert":
                documents = materialize(step["documents"], now)
                await database[step["collection"]].insert_many(documents)
                results.append(None)
            elif op == "shift":
                # Move named clocks of the matching documents by a number of minutes.
                delta = dt.timedelta(minutes=step["minutes"])
                async for document in database[step["collection"]].find(materialize(resolve(step.get("filter", {}), variables), now)):
                    changes = {f: document[f] + delta for f in step["fields"] if document.get(f) is not None}
                    if changes:
                        await database[step["collection"]].update_one({"_id": document["_id"]}, {"$set": changes})
                results.append(None)
            elif op == "update":
                filter_ = materialize(resolve(step["filter"], variables), now)
                update = materialize(resolve(step["update"], variables), now)
                await database[step["collection"]].update_many(filter_, update)
                results.append(None)
            elif op == "token":
                claims = dict(resolve(step["claims"], variables))
                for key in ("iat", "exp"):
                    if key in claims:
                        claims[key] = int((now + dt.timedelta(minutes=claims[key])).timestamp())
                variables[step["name"]] = jwt.encode(claims, step.get("key", SECRET_KEY), algorithm="HS256")
                results.append(None)
            elif op == "totp":
                # The authenticator code of a secret, `offset` time steps from now.
                totp = pyotp.TOTP(resolve(step["secret"], variables))
                variables[step["name"]] = totp.generate_otp(totp.timecode(now) + step.get("offset", 0))
                results.append(None)
            elif op == "passkey":
                variables[step["name"]] = passkey(step, variables)
                results.append(None)
            elif op == "request":
                client = clients.setdefault(step.get("client", "a"), Client())
                headers = {"user-agent": USER_AGENT, **resolve(step.get("headers", {}), variables)}
                if client.cookies:
                    headers["cookie"] = "; ".join(f"{k}={v}" for k, v in client.cookies.items())
                if step.get("csrf") and "cg_csrf" in client.cookies:
                    headers["x-csrf-token"] = client.cookies["cg_csrf"]
                if "bearer" in step:
                    headers["authorization"] = f"Bearer {resolve(step['bearer'], variables)}"
                kwargs: dict[str, object] = {"headers": headers}
                if "json" in step:
                    kwargs["json"] = resolve(step["json"], variables)
                if "form" in step:
                    kwargs["data"] = resolve(step["form"], variables)
                if "body" in step:
                    kwargs["content"] = step["body"].encode()
                if "query" in step:
                    kwargs["params"] = resolve(step["query"], variables)
                response = await http.request(step["method"], resolve(step["path"], variables), **kwargs)
                # Each scripted client keeps its own cookies; httpx's shared jar would hand them to every other.
                http.cookies.clear()
                cookies = response.headers.get_list("set-cookie")
                client.absorb(cookies)
                recorded: dict[str, object] = {"status": response.status_code}
                shown = {}
                for name in RECORDED_HEADERS:
                    if name in response.headers:
                        item = response.headers[name]
                        if name == "retry-after":
                            item = "<window>" if 800 <= int(item) <= 900 else item
                        shown[name] = item
                recorded["headers"] = shown
                recorded["cookies"] = [norm.cookie(c) for c in cookies]
                body: object
                if response.headers.get("content-type", "").startswith("application/json") and response.content:
                    data = response.json()
                    for name, path in step.get("save", {}).items():
                        variables[name] = path_get(data, path)
                    # Values that are random secrets in the response: labelled before anything else is.
                    for path, kind in step.get("secrets", {}).items():
                        found = path_get(data, path)
                        for item in found if isinstance(found, list) else [found]:
                            norm.secret(item, kind)
                    body = norm.value(validation_shape(data) if response.status_code == 422 else data)
                else:
                    body = response.text
                recorded["body"] = body
                results.append(recorded)
            else:
                raise ValueError(f"unknown step {op}")
    dump = {}
    for name in DUMPED:
        documents = [norm.value(d) async for d in database[name].find({})]
        if documents:
            dump[name] = documents
    return {"name": scenario["name"], "steps": scenario["steps"], "results": results, "dump": dump}


def validation_shape(data: dict) -> dict:
    """FastAPI's 422 body, kept to what a client reads: where each error is and its kind."""
    return {"detail": [{"type": e["type"], "loc": e["loc"]} for e in data["detail"]]}


async def main(out_dir: Path) -> None:
    url = os.environ.get("MONGODB_URL", "mongodb://localhost:27017")
    client = AsyncMongoClient(url, tz_aware=True)
    name = f"guardian_api_gen_{os.getpid()}"
    database = client[name]
    app = create_app()
    out = []
    # A stored expiry the TTL monitor removed mid-scenario would make the recording depend on its timing.
    await client.admin.command({"setParameter": 1, "ttlMonitorEnabled": False})
    try:
        vault = CredentialVault(get_settings())

        def seal(secret: str) -> str:
            return vault.encrypt_for_context(secret, context="totp-secret")

        for scenario in SCENARIOS(hash_password, seal):
            await client.drop_database(name)
            await init_beanie(database=database, document_models=document_models())
            out.append(await run_scenario(app, database, scenario))
            print(f"{scenario['name']}: {len(scenario['steps'])} steps", file=sys.stderr)
    finally:
        await client.admin.command({"setParameter": 1, "ttlMonitorEnabled": True})
        await client.drop_database(name)
        await client.close()
    text = json_util.dumps({"environment": ENVIRONMENT, "scenarios": out}, indent=1, ensure_ascii=False)
    (out_dir / "api.json").write_text(text + "\n")


if __name__ == "__main__":
    asyncio.run(main(Path(sys.argv[1])))
