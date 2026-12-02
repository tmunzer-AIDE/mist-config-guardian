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
import email
import email.policy
import hashlib
import json
import os
import re
import socket
import sys
import types
from pathlib import Path
from urllib.parse import unquote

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
# The settings a scenario may override (its ``settings``); cleared before each scenario.
SETTING_OVERRIDES = ["PUBLIC_BASE_URL", "CORS_ORIGINS", "APP_NAME", "ENVIRONMENT", "FORWARDED_ALLOW_IPS"]

import cbor2  # noqa: E402
import httpx  # noqa: E402
import jwt  # noqa: E402
import pyotp  # noqa: E402
from beanie import init_beanie  # noqa: E402
from bson import ObjectId, json_util  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding  # noqa: E402
from pymongo import AsyncMongoClient  # noqa: E402
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware  # noqa: E402

import mist_config_guardian_backend.integrations.ai_provider as ai_provider  # noqa: E402
import mist_config_guardian_backend.services.ai_assist as ai_assist  # noqa: E402
import mist_config_guardian_backend.integrations.mist as mist_integration  # noqa: E402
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
    "application_configuration",
    "notifications",
    "organizations",
    "snapshot_manifests",
    "restore_approvals",
    "restore_operations",
    "restore_operation_state",
    "restore_leases",
    "ai_request_audits",
]
# A sealed value in these contexts is shown opened, so a secret stored under the wrong context or a stale one shows.
# The Mist organization the scenarios' tokens belong to, whose webhook secret is shown opened.
MIST_ORG = "a1b2c3d4-0000-4000-8000-00000000c0de"
SEALED_CONTEXTS = [
    "ai-provider-key",
    "impact-ai-api-key",
    "smtp-password",
    "mist-api-credential",
    "service-token",
    f"webhook-signature:{MIST_ORG}",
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
    "content-disposition",
]

OID = re.compile(r"^[0-9a-f]{24}$")
SCOPED_OID = re.compile(r"^([a-z-]+):([0-9a-f]{24})$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ARGON2 = re.compile(r"^(\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$)[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$")
# Pydantic's form of an aware UTC datetime: microseconds only when there are any.
CLOCK = re.compile(r"^\d\d:\d\dZ$")
MONTHS = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"]
DAY = re.compile(r"^(\d\d) (" + "|".join(MONTHS) + ")$")
ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{6})?(Z|[+-]\d\d:\d\d)$")
# The seconds left in a throttle window, which depend on when the request lands inside it.
TOKEN_IN_LINK = re.compile(r"#token=([A-Za-z0-9_.~%-]+)")
# Where the scripted AI provider answers: the ``{ai}`` placeholder, shown as ``<ai>`` wherever it is stored or sent.
AI_ORIGIN = "http://ai.test"
WINDOW = re.compile(r"^Too many attempts; try again in (\d+) seconds$")


class Normalizer:
    """Labels by first appearance, so two runs that generate different values in the same order agree."""

    def __init__(self, start: dt.datetime, vault: CredentialVault) -> None:
        self.start = start
        self.vault = vault
        self.first_step = pyotp.TOTP("A" * 32).timecode(start)
        self.ids: dict[str, str] = {}
        self.secrets: dict[str, str] = {}
        self.digests: dict[str, str] = {}
        # The fake mail server's ports, which differ between runs.
        self.ports: set[int] = set()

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
            # A webhook secret is shown by its last four characters.
            if kind == "webhook_secret":
                self.secrets[value[-4:]] = f"last4({label})"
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
                key: self.step(item) if key == "totp_last_used_step"
                # How long a provider request took, which no two runs agree on.
                else "<ms>" if key == "duration_ms" and isinstance(item, int) and not isinstance(item, bool)
                else self.value(item)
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
        if isinstance(value, int) and not isinstance(value, bool) and value in self.ports:
            return "<smtp port>"
        return value

    def oid(self, text: str) -> str:
        return self.ids.setdefault(text, f"id{len(self.ids) + 1}")

    def string(self, text: str) -> object:
        if text in self.secrets:
            return self.secrets[text]
        if text.startswith(AI_ORIGIN):
            return "<ai>" + text[len(AI_ORIGIN):]
        if text.startswith("<svg"):
            return "<svg>"
        if "#token=" in text:
            return self.embedded(text)
        if text.startswith("otpauth://"):
            for value, label in self.secrets.items():
                if label.startswith("totp_secret#"):
                    text = text.replace(value, label)
            return text
        if OID.match(text):
            return self.oid(text)
        if match := SCOPED_OID.match(text):
            # A throttle scope naming a generated id.
            return f"{match.group(1)}:{self.oid(match.group(2))}"
        if HEX64.match(text):
            return f"sha256({self.digests[text]})" if text in self.digests else "<sha256>"
        if match := ARGON2.match(text):
            return f"{match.group(1)}<salt>$<hash>"
        if text.startswith("v1:"):
            for context in SEALED_CONTEXTS:
                try:
                    plain = self.vault.decrypt_for_context(text, context=context)
                except Exception:  # noqa: BLE001 - another context, or not ours at all
                    continue
                return f"<sealed {context}: {self.secrets.get(plain, plain)}>"
            return "<sealed>"
        if CLOCK.match(text):
            # A time of day the overview prints (`14:18Z`): which minute it falls in depends on when a step ran.
            return "<clock>"
        if match := DAY.match(text):
            # A day the overview prints (`06 SEP`), by its days from the start's.
            month = MONTHS.index(match.group(2)) + 1
            days = []
            for year in (self.start.year - 1, self.start.year, self.start.year + 1):
                try:
                    days.append((dt.date(year, month, int(match.group(1))) - self.start.date()).days)
                except ValueError:
                    continue
            return f"<day {min(days, key=abs)}d>"
        if match := ISO.match(text):
            moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
            return f"<iso {self.minutes(moment)}m {match.group(2)}>"
        if (match := WINDOW.match(text)) and 800 <= int(match.group(1)) <= 900:
            return "Too many attempts; try again in <window> seconds"
        if text.count(".") == 2 and text.startswith("eyJ"):
            return self.token(text)
        return text

    def embedded(self, text: str) -> str:
        """Text that carries secrets inside it, such as an activation link or a message, with each one labelled."""
        for value, label in sorted(self.secrets.items(), key=lambda item: -len(item[0])):
            text = text.replace(value, label)
        return text

    def mail(self, message: dict) -> dict:
        """A received message, its activation token labelled first."""
        for token in TOKEN_IN_LINK.findall(message["text"]):
            self.secret(unquote(token), "invitation_token")
        return {
            key: self.embedded(item) if key in {"text", "html"} else self.value(item)
            for key, item in message.items()
        }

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


class FakeSmtp:
    """A mail server on loopback that records what it is sent and answers as a ``mailer`` step scripts it.

    ``replies`` may refuse a command (``mail``, ``rcpt``, ``data``) or the end of the message (``end``) with a
    ``[code, text]`` reply, or drop the connection once the message has been written (``end: "drop"``).
    """

    def __init__(self) -> None:
        self.replies: dict[str, object] = {}
        self.received: list[dict] = []
        self.server: asyncio.Server | None = None
        self.port = 0

    async def start(self) -> None:
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        async def say(line: str) -> None:
            writer.write(line.encode() + b"\r\n")
            await writer.drain()

        def scripted(name: str) -> str | None:
            reply = self.replies.get(name)
            return f"{reply[0]} {reply[1]}" if isinstance(reply, list) else None

        try:
            await say("220 fake-smtp.test ESMTP")
            mail_from, rcpt_to = None, []
            while line := await reader.readline():
                command = line.decode(errors="replace").rstrip("\r\n")
                verb = command.split(" ", 1)[0].upper()
                if verb in {"EHLO", "HELO"}:
                    await say("250 fake-smtp.test")
                elif verb == "MAIL":
                    if refusal := scripted("mail"):
                        await say(refusal)
                        continue
                    mail_from = command.split(":", 1)[1].strip().strip("<>")
                    await say("250 2.1.0 OK")
                elif verb == "RCPT":
                    if refusal := scripted("rcpt"):
                        await say(refusal)
                        continue
                    rcpt_to.append(command.split(":", 1)[1].strip().strip("<>"))
                    await say("250 2.1.5 OK")
                elif verb == "DATA":
                    if refusal := scripted("data"):
                        await say(refusal)
                        continue
                    await say("354 End data with <CR><LF>.<CR><LF>")
                    data = b""
                    while (chunk := await reader.readline()) and chunk.rstrip(b"\r\n") != b".":
                        data += chunk[1:] if chunk.startswith(b"..") else chunk
                    self.received.append(received_message(mail_from, rcpt_to, data))
                    if self.replies.get("end") == "drop":
                        return
                    await say(scripted("end") or "250 2.0.0 Queued")
                elif verb == "RSET":
                    mail_from, rcpt_to = None, []
                    await say("250 2.0.0 OK")
                elif verb == "QUIT":
                    await say("221 2.0.0 Bye")
                    return
                else:
                    await say("502 5.5.2 Command not recognized")
        except ConnectionError:
            pass
        finally:
            writer.close()


def received_message(mail_from: str | None, rcpt_to: list[str], data: bytes) -> dict:
    """What a message says once decoded, whatever MIME encoding carried it."""
    message = email.message_from_bytes(data, policy=email.policy.default)
    sender = message["From"].addresses[0]

    def part(kind: str) -> str | None:
        body = message.get_body((kind,))
        return None if body is None else body.get_content().replace("\r\n", "\n").rstrip()

    return {
        "mail_from": mail_from,
        "rcpt_to": list(rcpt_to),
        "from": {"name": sender.display_name, "address": sender.addr_spec},
        "to": [address.addr_spec for address in message["To"].addresses],
        "subject": str(message["Subject"]),
        "text": part("plain"),
        "html": part("html"),
    }


def closed_port() -> int:
    """A loopback port nothing listens on."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class FakeMist:
    """The Mist API as a ``mist`` step scripts it, answering through httpx's mock transport.

    ``routes`` maps ``"METHOD /path"`` to the answers given in turn, the last one repeated: ``status``, ``json`` or
    ``body``, ``cookies`` (``Set-Cookie`` values), or ``drop`` to fail the connection. Every request is logged with
    the headers that carry a credential and its JSON body.
    """

    ORIGIN = "<mist>"

    def __init__(self) -> None:
        self.routes: dict[str, list[dict]] = {}
        self.served: dict[str, int] = {}
        self.log: list[dict] = []

    def script(self, routes: dict[str, list[dict]]) -> None:
        self.routes, self.served = routes, {}

    def handle(self, request: httpx.Request) -> httpx.Response:
        key = f"{request.method} {request.url.path}"
        origin = f"{request.url.scheme}://{request.url.netloc.decode()}"
        entry: dict[str, object] = {"request": key}
        for name in ("authorization", "cookie", "x-csrftoken", "referer"):
            if name in request.headers:
                entry[name] = request.headers[name].replace(origin, self.ORIGIN)
        if request.content:
            entry["json"] = json.loads(request.content)
        self.log.append(entry)
        answers = self.routes.get(key)
        if not answers:
            return httpx.Response(404, json={})
        answer = answers[min(self.served.get(key, 0), len(answers) - 1)]
        self.served[key] = self.served.get(key, 0) + 1
        if answer.get("drop"):
            raise httpx.ConnectError("connection dropped", request=request)
        headers = [("set-cookie", cookie) for cookie in answer.get("cookies", [])]
        if "json" in answer:
            return httpx.Response(answer.get("status", 200), headers=headers, json=answer["json"])
        return httpx.Response(answer.get("status", 200), headers=headers, content=answer.get("body", "").encode())


MIST = FakeMist()
# The AI provider, scripted the same way by a ``provider`` step.
AI = FakeMist()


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


def instant_text(item: object) -> object:
    """{"$now": minutes} as text a client would send: an instant relative to the run, in UTC with ``Z``.

    ``"offset"`` (minutes east) writes the same instant in local time with that offset, or with none when null.
    """
    if not (isinstance(item, dict) and "$now" in item and set(item) <= {"$now", "offset"}):
        return item
    moment = dt.datetime.now(dt.UTC).replace(microsecond=0) + dt.timedelta(minutes=item["$now"])
    if "offset" not in item:
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    if item["offset"] is None:
        return moment.strftime("%Y-%m-%dT%H:%M:%S")
    return moment.astimezone(dt.timezone(dt.timedelta(minutes=item["offset"]))).isoformat()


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


async def run_job(name: str, vault: CredentialVault) -> int:
    """The body of one periodic restore task (``tasks/restores.py``), on the scenario's database."""
    from mist_config_guardian_backend.integrations.mist import MistVerificationService  # noqa: PLC0415
    from mist_config_guardian_backend.services.approvals import expire_pending_approvals  # noqa: PLC0415
    from mist_config_guardian_backend.services.restore_authorization import (  # noqa: PLC0415
        RestoreAuthorizationService,
    )
    from mist_config_guardian_backend.services.restore_recovery import RestoreRecoveryService  # noqa: PLC0415

    settings = get_settings()
    if name == "restores.expire_credentials":
        return await RestoreAuthorizationService(settings, vault, MistVerificationService()).expire_stale_credentials()
    if name == "restores.recover_interrupted":
        return await RestoreRecoveryService(settings, vault).recover_interrupted()
    if name == "restores.expire_approvals":
        return await expire_pending_approvals()
    raise ValueError(f"unknown job {name}")


async def run_scenario(app: object, database: object, scenario: dict, smtp: FakeSmtp, vault: CredentialVault) -> dict:
    start = dt.datetime.now(dt.UTC)
    norm = Normalizer(start, vault)
    clients: dict[str, Client] = {}
    variables: dict[str, object] = {"ai": AI_ORIGIN}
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
            elif op == "mist":
                MIST.script(step.get("routes", {}))
                results.append(None)
            elif op == "provider":
                AI.script(step.get("routes", {}))
                results.append(None)
            elif op == "job":
                # One run of a periodic job, as Celery beat starts it, with what it asked Mist.
                asked = len(MIST.log)
                recorded = {"returned": await run_job(step["name"], vault)}
                if len(MIST.log) > asked:
                    recorded["mist"] = norm.value(MIST.log[asked:])
                results.append(recorded)
            elif op == "mailer":
                # The stored mail settings, all of them, pointed at the fake server (or at a port nothing listens on).
                smtp.replies = step.get("replies", {})
                port = closed_port() if step.get("closed") else smtp.port
                norm.ports.add(port)
                fields = {"smtp_host": "127.0.0.1", "smtp_port": port,
                          **materialize(resolve(step.get("smtp", {}), variables), now)}
                await database["application_configuration"].replace_one(
                    {"key": "global"}, {"created_at": now, "updated_at": now, "key": "global", **fields}, upsert=True)
                results.append(None)
            elif op == "passkey":
                variables[step["name"]] = passkey(step, variables)
                results.append(None)
            elif op == "request":
                client = clients.setdefault(step.get("client", "a"), Client())
                extra = {name: instant_text(value) for name, value in resolve(step.get("headers", {}), variables).items()}
                headers = {"user-agent": USER_AGENT, **extra}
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
                    kwargs["params"] = {key: instant_text(item) for key, item in resolve(step["query"], variables).items()}
                delivered = len(smtp.received)
                asked = len(MIST.log)
                asked_ai = len(AI.log)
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
                            if item is not None:
                                norm.secret(item, kind)
                    if "unshared_report_sections" in step:
                        data = without_report_sections(data, step["unshared_report_sections"])
                    mail = [norm.mail(m) for m in smtp.received[delivered:]]
                    body = norm.value(validation_shape(data) if response.status_code == 422 else data)
                else:
                    mail = [norm.mail(m) for m in smtp.received[delivered:]]
                    body = response.text
                recorded["body"] = body
                if mail:
                    recorded["mail"] = mail
                if len(MIST.log) > asked:
                    recorded["mist"] = norm.value(MIST.log[asked:])
                if len(AI.log) > asked_ai:
                    recorded["ai"] = norm.value(AI.log[asked_ai:])
                if "save_mail" in step:
                    variables[step["save_mail"]] = (
                        unquote(TOKEN_IN_LINK.findall(mail[-1]["text"] and smtp.received[-1]["text"])[0])
                        if mail else None)
                results.append(recorded)
            else:
                raise ValueError(f"unknown step {op}")
    dump = {}
    for name in DUMPED:
        documents = [norm.value(d) async for d in database[name].find({})]
        if documents:
            dump[name] = documents
    return {"name": scenario["name"], "settings": scenario.get("settings", {}), "steps": scenario["steps"],
            "results": results, "dump": dump}


def without_report_sections(value: object, sections: list[str]) -> object:
    """The body without the named sections of each Guardian ``report`` in it, wherever it is nested."""
    if isinstance(value, list):
        return [without_report_sections(item, sections) for item in value]
    if not isinstance(value, dict):
        return value
    kept = {}
    for key, item in value.items():
        if key == "report" and isinstance(item, dict):
            item = {name: section for name, section in item.items() if name not in sections}
        kept[key] = without_report_sections(item, sections)
    return kept


def validation_shape(data: dict) -> dict:
    """FastAPI's 422 body, kept to what a client reads: where each error is and its kind. A route's own 422
    carries its message instead, kept whole."""
    if not isinstance(data.get("detail"), list):
        return data
    return {"detail": [{"type": e["type"], "loc": e["loc"]} for e in data["detail"]]}


async def main(out_dir: Path) -> None:
    url = os.environ.get("MONGODB_URL", "mongodb://localhost:27017")
    client = AsyncMongoClient(url, tz_aware=True)
    name = f"guardian_api_gen_{os.getpid()}"
    database = client[name]
    smtp = FakeSmtp()
    await smtp.start()
    # Every request to Mist goes to the scripted API instead; which host each region names is compared on its own.
    mock = httpx.MockTransport(MIST.handle)

    class MistClient(httpx.AsyncClient):
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(*args, transport=mock, **kwargs)

    mist_integration.httpx = types.SimpleNamespace(**{**vars(httpx), "AsyncClient": MistClient})
    # Every request to the AI provider goes to the scripted provider.
    ai_mock = httpx.MockTransport(AI.handle)

    class ProviderClient(httpx.AsyncClient):
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(*args, transport=ai_mock, **kwargs)

    ai_provider.httpx = types.SimpleNamespace(**{**vars(httpx), "AsyncClient": ProviderClient})
    # Restore cleanup signs captured Mist sessions out with its own client.
    import mist_config_guardian_backend.services.restore_authorization as restore_authorization  # noqa: PLC0415

    restore_authorization.httpx = mist_integration.httpx
    # The snapshot route queues its job through Celery, which has no broker here: the queued task takes a fresh
    # identifier, as the Rust job queue gives its job one.
    from mist_config_guardian_backend.worker import celery_app

    celery_app.send_task = lambda *args, **kwargs: types.SimpleNamespace(id=str(ObjectId()))
    out = []
    # A stored expiry the TTL monitor removed mid-scenario would make the recording depend on its timing.
    await client.admin.command({"setParameter": 1, "ttlMonitorEnabled": False})
    try:
        vault = CredentialVault(get_settings())

        def seal(secret: str, context: str = "totp-secret") -> str:
            return vault.encrypt_for_context(secret, context=context)

        # GUARDIAN_ONLY limits a run to the scenarios whose name contains it, while one is being written.
        only = os.environ.get("GUARDIAN_ONLY", "")
        for scenario in [s for s in SCENARIOS(hash_password, seal) if only in s["name"]]:
            await client.drop_database(name)
            await init_beanie(database=database, document_models=document_models())
            # A scenario may run under other settings: the app is built again from them.
            for key in SETTING_OVERRIDES:
                os.environ.pop(key, None)
            os.environ.update(ENVIRONMENT | scenario.get("settings", {}))
            get_settings.cache_clear()
            smtp.received.clear()
            MIST.script({})
            AI.script({})
            # Python keeps recent AI summaries in its process; each Rust scenario starts a new application.
            ai_assist._SUMMARY_CACHE.clear()
            # Served by uvicorn, the API sees the client a trusted proxy forwards.
            app = ProxyHeadersMiddleware(create_app(), trusted_hosts=os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1"))
            out.append(await run_scenario(app, database, scenario, smtp, vault))
            print(f"{scenario['name']}: {len(scenario['steps'])} steps", file=sys.stderr)
    finally:
        await client.admin.command({"setParameter": 1, "ttlMonitorEnabled": True})
        await client.drop_database(name)
        await smtp.stop()
        await client.close()
    text = json_util.dumps({"environment": ENVIRONMENT, "region_hosts": {
        region.value: host for region, host in mist_integration.REGION_HOSTS.items()}, "scenarios": out}, indent=1, ensure_ascii=False)
    (out_dir / "api.json").write_text(text + "\n")


if __name__ == "__main__":
    asyncio.run(main(Path(sys.argv[1])))
