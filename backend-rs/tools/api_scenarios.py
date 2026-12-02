"""The request scenarios `gen_api.py` runs against the Python API and the Rust API test replays.

A scenario is plain data, so both sides run exactly the same thing. Its ``settings`` override environment variables
of the service for that scenario. Steps:

- ``request``: ``client`` (a browser with its own cookies), ``method``, ``path``, and optionally ``json``, ``form``,
  ``body`` (raw text), ``query``, ``headers``, ``csrf`` (echo the CSRF cookie in its header), ``bearer`` and ``save``
  (``{name: "path.in.json"}`` for later steps) and ``secrets`` (``{"path": kind}``: random secrets in the response,
  each element of a list, to label) and ``unshared_report_sections`` (keys removed from every Guardian ``report``
  object in the body before it is recorded: the sections one backend renders and the other does not).
  ``{"$var": name}`` and ``"{name}"`` in a value use what was saved.
- ``insert``: documents into a collection, in extended JSON, with ``{"$now": minutes}`` for a time relative to the
  run.
- ``shift``: move the named date fields of the matching documents by a number of minutes.
- ``update``: an update_many, for a state no request produces on its own.
- ``totp``: save as ``name`` the authenticator code of ``secret`` (a value or ``{"$var": name}``), ``offset`` time
  steps from now.
- ``passkey``: save as ``name`` what a software authenticator answers to the WebAuthn ``options`` of an earlier
  response: an attestation (``ceremony`` ``create``) or an assertion (``get``) with ``key`` (``kind`` es256, ed25519
  or rs256 and its ``private`` material) for ``credential_id``; optionally ``fmt`` (none, packed), ``uv``, ``be``,
  ``bs``, ``sign_count``, ``attachment``, ``transports``, and the wrong ``origin``, ``rp_id``, ``type`` or
  ``challenge``, or ``tamper`` to sign something else.
- ``mailer``: store mail settings (``smtp``: fields of the configuration document) pointed at the fake mail server
  the recorder runs, or with ``closed`` at a port nothing listens on, and script its ``replies``. Messages it
  receives during a request are recorded with that request; a request's ``save_mail`` saves the activation token of
  the last message under that name.
- ``provider``: script the AI provider as ``mist`` scripts Mist (``routes`` by ``"METHOD /path"``). It answers at the
  origin ``{ai}`` names, shown as ``<ai>`` in the recording; the requests it receives are recorded with the request
  that caused them.
- ``job``: one run of the periodic job ``name`` (``restores.expire_credentials``, ``restores.recover_interrupted``,
  ``restores.expire_approvals``), recording what it returned and what it asked Mist.
- ``token``: sign a bearer token with ``claims`` (``iat`` and ``exp`` in minutes from now), under the service's secret
  key or another ``key``.
"""

import hashlib
import json

API = "/api/v1"
PASSWORD = "correct horse battery staple"
ADMIN = "65a1f0000000000000000001"
OPERATOR = "65a1f0000000000000000002"
VIEWER = "65a1f0000000000000000003"
INACTIVE = "65a1f0000000000000000004"
FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
SAFARI = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari"


def user(hash_password, oid: str, email: str, role: str, **fields: object) -> dict:
    """A stored user in the field order Beanie writes."""
    document: dict[str, object] = {
        "_id": {"$oid": oid},
        "created_at": {"$now": -600},
        "updated_at": {"$now": -600},
        "email": email,
        "display_name": email.split("@")[0].title(),
        "password_hash": hash_password(fields.pop("password", PASSWORD)),
        "role": role,
        "is_active": True,
        "status": "active",
        "preferences": {"timezone": "UTC", "clock": "24h", "landing_page": "overview"},
        "totp": None,
        "totp_last_used_step": None,
        "pending_email_change": None,
        "invited_by": None,
        "invitation_token_hash": None,
        "invitation_expires_at": None,
        "invitation_revoked_at": None,
        "password_changed_at": None,
        "last_login_at": None,
    }
    document.update(fields)
    return document


def login(client: str, email: str, password: str = PASSWORD, **extra: object) -> dict:
    return {
        "op": "request",
        "client": client,
        "method": "POST",
        "path": f"{API}/auth/login",
        "form": {"username": email, "password": password},
        **extra,
    }


def get(client: str, path: str, **extra: object) -> dict:
    return {"op": "request", "client": client, "method": "GET", "path": f"{API}{path}", **extra}


def post(client: str, path: str, **extra: object) -> dict:
    return {"op": "request", "client": client, "method": "POST", "path": f"{API}{path}", **extra}


def staff(hash_password) -> dict:
    return {
        "op": "insert",
        "collection": "users",
        "documents": [
            user(hash_password, ADMIN, "admin@example.net", "administrator"),
            user(hash_password, OPERATOR, "operator@example.net", "operator"),
            user(hash_password, VIEWER, "viewer@example.net", "viewer", preferences={
                "timezone": "Europe/Paris", "clock": "12h", "landing_page": "changes"}),
            user(hash_password, INACTIVE, "gone@example.net", "operator", is_active=False, status="deactivated"),
        ],
    }


def send(client: str, method: str, path: str, **extra: object) -> dict:
    return {"op": "request", "client": client, "method": method, "path": f"{API}{path}", "csrf": True, **extra}


def totp(name: str, secret: object, offset: int = 0) -> dict:
    return {"op": "totp", "name": name, "secret": secret, "offset": offset}


# A seeded authenticator, for an account enrolled before the scenario starts.
KNOWN_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
KNOWN_RECOVERY_CODES = ["AAAAA-BBBBB", "CCCCC-DDDDD"]


# Software authenticator keys: published test vectors (RFC 6979 A.2.5, RFC 8032 7.1) and a throwaway RSA key.
ES256 = {"kind": "es256", "private": "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"}
ES256_OTHER = {"kind": "es256", "private": "0f56db78ca460b055c500064824bed999a25aaf48ebb519ac201537b85479813"}
ED25519 = {"kind": "ed25519", "private": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"}
RS256 = {"kind": "rs256", "private": """-----BEGIN PRIVATE KEY-----
MIIEuwIBADANBgkqhkiG9w0BAQEFAASCBKUwggShAgEAAoIBAQC7sz7Och5mK3lT
1kcunmyBCMA3WYRbVfqmdBZvK0cmealBgeNbC32gnox79W6UxTAOMjFbTFjq49wM
UtF9HKmixlGG1qRBOgiQknHHGAVld2cFJTfdQFE21rqNOYM7VoLFX/WMGAGp3jZZ
k7WAOEzkEPrRglZm+UD//C+WQShz+0CkNsssuUtdVzUZ7Gu9iGmNxqOeAFPeF1mg
c1WY1QbOdxT+7E63DRKeoKb/1WO1UUU0hgFC1US0unsxH4p3nyK3NY0r9Li9LwM4
t9LLotkE1+1ZWIokfWRM8EKeFsQ6MxLABsc/lOUtjPJJl53W4zpU5GsJczbwXGfQ
i3mvtFY1AgMBAAECgf8Vi6qp9frBtp6eAQO+82MDWtDijhwhE4Md4COBtcJnlkMx
T0dMCDcJpLSxc/0MJC8cmnlyuZQu/3se6oa1tmMp0t1S+1lzpYsOR7gmEHNltIlv
pne6LNTC64BImsq48wPZ7A77uXTjN8KijqdY45tOONGoLX9RufWBvbRaXhvfWBZk
FViQ5ci4EW+92uSLk60WcOV7Pug32aeQKWqemN0r+dRNs+aGcwVtUsVdBGqaIB84
7YKNVZyMwcfgPW7u0GZgV0Iig4q3kXqAsBxpdgup6WremRog7cbGM15G8a8A4Hcd
vl/f3RsqH/OYN5JHe9icMxiQrzm5qPFjvr7NBkUCgYEA5+HzmeoF31huqtNtgFO2
Ei36TIWcpZkkPnhX443WENiv1Kej1zUcMyP0uhhYOe01SbOnDUyYOlOt1brSiSaa
qUoL+htxcgMLMdcFm5Q9160CI+SE9TO4s9HMMUplLe9GQ4COlvxOAxUtwE52IhOl
2dZNifIPKJFtgb4O/3B9hV8CgYEAzzjnL0V4SBSQEaoM4TOZsqLKL7phNogE38VL
Ts8eXBSruztqwj7a/tFihUKXE7o36Qlg5xHhv22U2M2x7v+xfUUV1OtfHqjTtY8D
hwshvteE10hec47WVAESUfDWwzmpwgMc8z7owK8LCoxiXjiYcd0aIJSkY8CGClIv
ftBGGOsCgYBpJeamxp3/F0SnpdQjutH3EG5NwNC1runmgf+oqiqF3RxuW85JykWN
UyKoOF3Zdp0RXKvFthPZbxSGtH6/voeneHJR6ZvZzVOIOC7My733TPaJfBhmcBuz
PtFPEKMs3zGHboY6JRLjBvmGGI4tCafNTgY/JUqGZNu5V4vJfSMOFQKBgENAL18b
B5c0/TCOZJGtomLkDAQDU8tTx2kr6W3RMAQoPTeNZ+9UYNQz9epTmx4u4DhD7+vt
1LrAgH7/+pAa8Wo7QoOQQ5V6qwKQQE/SYAhEf3sypFySbaJjmqN3Kuu+ygYJ5ppW
v0jRRh8NQltbuLWzUOhj9RnegGHXHEzmoOkzAoGBAJgc+JLFAWcIpxfhpsI9kcvS
ejgVqsQYp+wpsLFXO8lbCMn+tyuHYe7sLvoSpZtcsn8PVa2xVgB5vTMJle4/+c3X
e43eGo6+YV1vXcT/pdxoVbl6HSA4OGCmp+QJzMFiavGcFvRL5n6iJ+FcdqpRqVIj
1kpF263fTiegLhitOZeu
-----END PRIVATE KEY-----"""}
# A security key's attestation: its certificate (self-signed, for tests) and the key that signs with it.
ATTESTATION = {"private": "1" * 64, "certificate": (
    "308201353081dba003020102020101300a06082a8648ce3d04030230243122302006035504030c19477561726469616e2074"
    "657374206174746573746174696f6e301e170d3236303130313030303030305a170d3436303130313030303030305a302431"
    "22302006035504030c19477561726469616e2074657374206174746573746174696f6e3059301306072a8648ce3d02010608"
    "2a8648ce3d030107034200040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97"
    "712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794300a06082a8648ce3d0403020349003046022100cffa5542"
    "4644b4be7d949f403fb2fa89b6d4c274b99d675d8e831ade2938f8d6022100af2ef5d815d10a56521b3df40515bbd88dea24"
    "05366b3ee7ee02cc3090dbeebb"
)}
LAPTOP = "AQIDBAUGBwgJCgsMDQ4PEA"
U2F_KEY = "dTJmLWtleQ"
YUBIKEY = "eXViaWtleS01"
TOKEN = "ESIzRFVmd4iZqrvM3e7_AA"
HELLO = "_-7dzLuqmYh3ZlVEMyIRAA"
PHONE = "cGhvbmUtY3JlZGVudGlhbA"


def create(name: str, options: str, key: dict, credential_id: str, **extra: object) -> dict:
    return {"op": "passkey", "name": name, "ceremony": "create", "options": {"$var": options}, "key": key,
            "credential_id": credential_id, **extra}


def assertion(name: str, options: str, key: dict, credential_id: str, **extra: object) -> dict:
    return {"op": "passkey", "name": name, "ceremony": "get", "options": {"$var": options}, "key": key,
            "credential_id": credential_id, **extra}


def registration(client: str, name: str, **extra: object) -> dict:
    """Ask for registration options, saving them and their token under ``name``."""
    return send(client, "POST", "/account/passkeys/options", json={"password": PASSWORD},
                save={name: "options", f"{name}_token": "challenge_token"},
                secrets={"options.challenge": "challenge"}, **extra)


def register(client: str, options: str, credential: str, **fields: object) -> dict:
    return send(client, "POST", "/account/passkeys",
                json={"challenge_token": {"$var": f"{options}_token"}, "credential": {"$var": credential}, **fields})


def sign_in_options(client: str, name: str) -> dict:
    return post(client, "/auth/passkey/options", save={name: "options", f"{name}_token": "challenge_token"},
                secrets={"options.challenge": "challenge"})


def verify(client: str, name: str, credential: str) -> dict:
    return post(client, "/auth/passkey/verify",
                json={"challenge_token": {"$var": f"{name}_token"}, "credential": {"$var": credential}})


def SCENARIOS(hash_password, seal) -> list[dict]:  # noqa: N802 - read as a constant by gen_api.py
    bootstrap = {
        "name": "bootstrap the first administrator",
        "steps": [
            get("a", "/auth/bootstrap"),
            post("a", "/auth/bootstrap", json={
                "email": "Root@Example.NET", "display_name": "Root", "password": PASSWORD,
                "bootstrap_token": "wrong"}),
            post("a", "/auth/bootstrap", json={
                "email": "not-an-address", "display_name": "", "password": "short", "bootstrap_token": "x"}),
            post("a", "/auth/bootstrap", json={"email": "root@example.net"}),
            post("a", "/auth/bootstrap", body="{not json", headers={"content-type": "application/json"}),
            post("a", "/auth/bootstrap", json={
                "email": "Root@Example.NET", "display_name": "  Root  ", "password": PASSWORD,
                "bootstrap_token": "bootstrap-token-not-a-secret"}),
            post("a", "/auth/bootstrap", json={
                "email": "second@example.net", "display_name": "Second", "password": PASSWORD,
                "bootstrap_token": "bootstrap-token-not-a-secret"}),
            get("a", "/auth/bootstrap"),
            login("a", "ROOT@example.net"),
            get("a", "/auth/me"),
        ],
    }

    sign_in = {
        "name": "password sign-in, session cookies, CSRF and sign-out",
        "steps": [
            staff(hash_password),
            get("a", "/auth/me"),
            login("a", "admin@example.net", "wrong password"),
            login("a", "nobody@example.net"),
            login("a", "gone@example.net"),
            post("a", "/auth/login", form={"username": "admin@example.net"}),
            post("a", "/auth/login", form={"username": "", "password": PASSWORD, "grant_type": "client_credentials"}),
            post("a", "/auth/login", json={"username": "admin@example.net", "password": PASSWORD}),
            login("a", " Admin@Example.net ".strip(), headers={"user-agent": FIREFOX}),
            get("a", "/auth/me"),
            login("b", "viewer@example.net", headers={"user-agent": SAFARI}),
            get("b", "/auth/me"),
            post("a", "/auth/logout"),
            {**post("a", "/auth/logout"), "headers": {"x-csrf-token": "forged"}},
            post("a", "/auth/logout", csrf=True),
            get("a", "/auth/me"),
            post("a", "/auth/logout"),
            get("b", "/auth/me"),
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": VIEWER}},
             "update": {"$set": {"is_active": False}}},
            get("b", "/auth/me"),
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": VIEWER}},
             "update": {"$set": {"is_active": True}}},
            get("b", "/auth/me"),
        ],
    }

    lifetimes = {
        "name": "idle, expired and revoked sessions; activity is recorded once a minute",
        "steps": [
            staff(hash_password),
            login("a", "operator@example.net"),
            login("b", "viewer@example.net"),
            login("c", "admin@example.net"),
            # Seen 45 seconds ago: not recorded again.
            {"op": "shift", "collection": "user_sessions", "filter": {"user_id": {"$oid": ADMIN}},
             "fields": ["last_seen_at", "updated_at"], "minutes": -0.75},
            get("c", "/auth/me"),
            {"op": "shift", "collection": "user_sessions", "filter": {"user_id": {"$oid": OPERATOR}},
             "fields": ["last_seen_at"], "minutes": -30},
            get("a", "/auth/me"),
            get("a", "/auth/me"),
            {"op": "shift", "collection": "user_sessions", "filter": {"user_id": {"$oid": OPERATOR}},
             "fields": ["last_seen_at"], "minutes": -721},
            get("a", "/auth/me"),
            {"op": "shift", "collection": "user_sessions", "filter": {"user_id": {"$oid": VIEWER}},
             "fields": ["expires_at"], "minutes": -43201},
            get("b", "/auth/me"),
            {"op": "update", "collection": "user_sessions", "filter": {"user_id": {"$oid": ADMIN}},
             "update": {"$set": {"revoked_at": {"$now": -1}}}},
            get("c", "/auth/me"),
            post("c", "/auth/logout", csrf=True),
        ],
    }

    throttle = {
        "name": "sign-in failures are throttled per account and released per address",
        "steps": [
            staff(hash_password),
            *[login("a", "operator@example.net", f"wrong {n}") for n in range(10)],
            login("a", "operator@example.net"),
            login("b", "Operator@example.net", "wrong again"),
            login("a", "admin@example.net", "wrong"),
            login("a", "admin@example.net"),
            {"op": "shift", "collection": "throttle_buckets", "filter": {"key": "account:operator@example.net"},
             "fields": ["expires_at"], "minutes": -16},
            login("a", "operator@example.net"),
        ],
    }

    bearer = {
        "name": "bearer access tokens",
        "steps": [
            staff(hash_password),
            {"op": "token", "name": "good", "claims": {
                "sub": ADMIN, "iss": "mist-config-guardian", "aud": "mist-config-guardian", "iat": 0, "exp": 30}},
            get("a", "/auth/me", bearer={"$var": "good"}),
            {"op": "token", "name": "expired", "claims": {
                "sub": ADMIN, "iss": "mist-config-guardian", "aud": "mist-config-guardian", "iat": -60, "exp": -5}},
            get("a", "/auth/me", bearer={"$var": "expired"}),
            {"op": "token", "name": "audience", "claims": {
                "sub": ADMIN, "iss": "mist-config-guardian", "aud": "mfa-challenge", "iat": 0, "exp": 30}},
            get("a", "/auth/me", bearer={"$var": "audience"}),
            {"op": "token", "name": "forged", "key": "someone-else's-key-0123456789-0123456789-0123456789", "claims": {
                "sub": ADMIN, "iss": "mist-config-guardian", "aud": "mist-config-guardian", "iat": 0, "exp": 30}},
            get("a", "/auth/me", bearer={"$var": "forged"}),
            {"op": "token", "name": "inactive", "claims": {
                "sub": INACTIVE, "iss": "mist-config-guardian", "aud": "mist-config-guardian", "iat": 0, "exp": 30}},
            get("a", "/auth/me", bearer={"$var": "inactive"}),
            get("a", "/auth/me", bearer="garbage"),
            get("a", "/auth/me", headers={"authorization": "Basic YWRtaW46cGFzcw=="}),
            # A session cookie wins over a bearer token; a dead one falls back to it.
            login("b", "viewer@example.net"),
            get("b", "/auth/me", bearer={"$var": "good"}),
            {"op": "update", "collection": "user_sessions", "filter": {}, "update": {"$set": {"revoked_at": {"$now": 0}}}},
            get("b", "/auth/me", bearer={"$var": "good"}),
            post("b", "/auth/logout", bearer={"$var": "good"}),
        ],
    }

    totp_user = {
        "name": "an account with an authenticator is challenged for its code",
        "steps": [
            staff(hash_password),
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": OPERATOR}}, "update": {"$set": {
                "totp": {"encrypted_secret": "v1:placeholder", "confirmed_at": {"$now": -60},
                         "recovery_code_hashes": [], "recovery_codes_viewed_at": {"$now": -60}}}}},
            login("a", "operator@example.net"),
            get("a", "/auth/me"),
        ],
    }

    guard = {
        "name": "writes to organizations are refused while browsing the past",
        "steps": [
            staff(hash_password),
            login("a", "admin@example.net"),
            post("a", "/organizations", headers={"x-config-guardian-as-of": "2026-01-01T00:00:00Z"}, csrf=True),
            post("a", "/organizations/65a1f00000000000000000aa/snapshots",
                 headers={"x-config-guardian-as-of": "2026-01-01T00:00:00Z"}),
            {"op": "request", "client": "a", "method": "DELETE", "path": f"{API}/organizations/x/anything",
             "headers": {"x-config-guardian-as-of": "yesterday"}},
            post("a", "/auth/logout", headers={"x-config-guardian-as-of": "2026-01-01T00:00:00Z"}, csrf=True),
            get("a", "/auth/bootstrap", headers={"x-config-guardian-as-of": "2026-01-01T00:00:00Z"}),
            get("a", "/auth/login"),
            {"op": "request", "client": "a", "method": "DELETE", "path": f"{API}/auth/bootstrap"},
            get("a", "/auth/nothing-here"),
            get("a", "/nothing-here"),
        ],
    }

    cors = {
        "name": "cross-origin requests from the configured origins",
        "steps": [
            get("a", "/auth/bootstrap", headers={"origin": "http://localhost:4200"}),
            get("a", "/auth/bootstrap", headers={"origin": "https://evil.example.com"}),
            {"op": "request", "client": "a", "method": "OPTIONS", "path": f"{API}/auth/login", "headers": {
                "origin": "https://guardian.example.net", "access-control-request-method": "POST",
                "access-control-request-headers": "content-type, x-csrf-token"}},
            {"op": "request", "client": "a", "method": "OPTIONS", "path": f"{API}/auth/login", "headers": {
                "origin": "https://evil.example.com", "access-control-request-method": "POST"}},
            {"op": "request", "client": "a", "method": "OPTIONS", "path": f"{API}/auth/login", "headers": {
                "origin": "http://localhost:4200", "access-control-request-method": "PURGE"}},
            {**get("a", "/auth/bootstrap"), "headers": {"origin": "https://guardian.example.net"}},
        ],
    }

    enrollment = {
        "name": "authenticator enrollment, recovery codes, step-up and removal",
        "steps": [
            staff(hash_password),
            # Malformed JSON is refused before anything else, a missing body only after authentication.
            send("b", "POST", "/account/totp/enroll", body="{", headers={"content-type": "application/json"}),
            send("b", "POST", "/account/totp/enroll"),
            login("a", "admin@example.net"),
            send("a", "POST", "/account/totp/enroll"),
            send("a", "POST", "/account/totp/enroll", body='{"password": "x"}'),
            send("a", "POST", "/account/totp/enroll", json={"password": ""}),
            post("a", "/account/totp/enroll", json={"password": PASSWORD}),
            send("a", "POST", "/account/totp/enroll", json={"password": "wrong"}),
            send("a", "POST", "/account/totp/enroll", json={"password": PASSWORD},
                 save={"first": "secret"}, secrets={"secret": "totp_secret"}),
            # An enrollment left too long has to be started again.
            {"op": "shift", "collection": "pending_totp_enrollments", "filter": {}, "fields": ["expires_at"],
             "minutes": -16},
            totp("expired_code", {"$var": "first"}),
            send("a", "POST", "/account/totp/confirm", json={"code": {"$var": "expired_code"}}),
            send("a", "POST", "/account/totp/enroll", json={"password": PASSWORD}, secrets={"secret": "totp_secret"}),
            send("a", "POST", "/account/totp/enroll", json={"password": PASSWORD},
                 save={"secret": "secret"}, secrets={"secret": "totp_secret"}),
            send("a", "POST", "/account/totp/confirm", json={"code": "12345678901234567"}),
            send("a", "POST", "/account/totp/confirm", json={"code": "000000"}),
            totp("code", {"$var": "secret"}),
            send("a", "POST", "/account/totp/confirm", json={"code": {"$var": "code"}},
                 save={"rc1": "recovery_codes.0", "rc2": "recovery_codes.1"},
                 secrets={"recovery_codes": "recovery"}),
            send("a", "POST", "/account/totp/confirm", json={"code": {"$var": "code"}}),
            send("a", "POST", "/account/totp/enroll", json={"password": PASSWORD}),
            get("a", "/auth/me"),
            # Signing in again now takes the second factor.
            send("a", "POST", "/auth/logout"),
            login("a", "admin@example.net", save={"challenge": "challenge_token"}),
            post("a", "/auth/login/mfa", json={"challenge_token": {"$var": "challenge"}, "code": "999999"}),
            post("a", "/auth/login/mfa", json={"challenge_token": {"$var": "challenge"}, "code": {"$var": "rc1"}}),
            get("a", "/account/profile"),
            send("a", "POST", "/account/mfa/step-up", json={"code": {"$var": "rc1"}}),
            send("a", "POST", "/account/mfa/step-up", json={"code": ""}),
            send("a", "POST", "/account/mfa/step-up", json={"code": {"$var": "code"}}),
            send("a", "POST", "/account/mfa/step-up", json={"code": {"$var": "code"}}),
            send("a", "POST", "/account/totp/recovery-codes", json={"password": "wrong"}),
            send("a", "POST", "/account/totp/recovery-codes", json={"password": PASSWORD},
                 save={"rc3": "recovery_codes.0"}, secrets={"recovery_codes": "recovery"}),
            send("a", "POST", "/account/mfa/step-up", json={"code": {"$var": "rc2"}}),
            # A step-up older than its window no longer covers removing the factor.
            {"op": "shift", "collection": "user_sessions", "filter": {}, "fields": ["mfa_verified_at"],
             "minutes": -11},
            send("a", "DELETE", "/account/totp", json={"password": PASSWORD}),
            send("a", "DELETE", "/account/totp"),
            totp("next", {"$var": "secret"}, 1),
            send("a", "POST", "/account/mfa/step-up", json={"code": {"$var": "next"}}),
            totp("previous", {"$var": "secret"}, -1),
            send("a", "POST", "/account/mfa/step-up", json={"code": {"$var": "previous"}}),
            send("a", "DELETE", "/account/totp", json={"password": "wrong"}),
            send("a", "DELETE", "/account/totp", json={"password": PASSWORD}),
            send("a", "DELETE", "/account/totp", json={"password": PASSWORD}),
            send("a", "POST", "/account/totp/recovery-codes", json={"password": PASSWORD}),
            send("a", "POST", "/account/mfa/step-up", json={"code": "123456"}),
            get("a", "/auth/me"),
        ],
    }

    second_factor = {
        "name": "completing a sign-in with an authenticator or recovery code",
        "steps": [
            staff(hash_password),
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": OPERATOR}}, "update": {"$set": {
                "totp": {"encrypted_secret": seal(KNOWN_SECRET), "confirmed_at": {"$now": -60},
                         "recovery_code_hashes": [
                             hashlib.sha256(c.replace("-", "").encode()).hexdigest() for c in KNOWN_RECOVERY_CODES],
                         "recovery_codes_viewed_at": {"$now": -60}}}}},
            login("a", "operator@example.net", save={"first": "challenge_token"}),
            post("a", "/auth/login/mfa", json={"challenge_token": {"$var": "first"}}),
            post("a", "/auth/login/mfa", json={"challenge_token": "", "code": "x" * 65}),
            post("a", "/auth/login/mfa", json={"challenge_token": "not-a-token", "code": "123456"}),
            {"op": "token", "name": "wrong_audience", "claims": {
                "sub": OPERATOR, "iss": "mist-config-guardian", "aud": "mist-config-guardian", "jti": "h",
                "iat": 0, "exp": 5}},
            post("a", "/auth/login/mfa", json={"challenge_token": {"$var": "wrong_audience"}, "code": "123456"}),
            {"op": "token", "name": "no_record", "claims": {
                "sub": OPERATOR, "iss": "mist-config-guardian", "aud": "mfa-challenge", "jti": "unknown",
                "iat": 0, "exp": 5}},
            post("a", "/auth/login/mfa", json={"challenge_token": {"$var": "no_record"}, "code": "123456"}),
            {"op": "token", "name": "no_handle", "claims": {
                "sub": OPERATOR, "iss": "mist-config-guardian", "aud": "mfa-challenge", "iat": 0, "exp": 5}},
            post("a", "/auth/login/mfa", json={"challenge_token": {"$var": "no_handle"}, "code": "123456"}),
            # Five wrong codes exhaust a challenge: a right one no longer completes it. Codes two steps away are
            # outside the window.
            totp("too_old", KNOWN_SECRET, -2),
            totp("too_new", KNOWN_SECRET, 2),
            *[post("a", "/auth/login/mfa", json={"challenge_token": {"$var": "first"}, "code": code})
              for code in [{"$var": "too_old"}, {"$var": "too_new"}, "000000", "000001", "000002"]],
            totp("code", KNOWN_SECRET, -1),
            post("a", "/auth/login/mfa", json={"challenge_token": {"$var": "first"}, "code": {"$var": "code"}}),
            login("a", "operator@example.net", save={"second": "challenge_token"}),
            # The step before this one is still accepted.
            post("a", "/auth/login/mfa", json={"challenge_token": {"$var": "second"}, "code": {"$var": "code"}}),
            get("a", "/auth/me"),
            post("a", "/auth/login/mfa", json={"challenge_token": {"$var": "second"}, "code": {"$var": "code"}}),
            # A code is good once, and so is a recovery code, however it is typed.
            login("b", "operator@example.net", save={"third": "challenge_token"}),
            post("b", "/auth/login/mfa", json={"challenge_token": {"$var": "third"}, "code": {"$var": "code"}}),
            post("b", "/auth/login/mfa", json={"challenge_token": {"$var": "third"}, "code": "aaaaa bbbbb"}),
            login("c", "operator@example.net", save={"fourth": "challenge_token"}),
            post("c", "/auth/login/mfa", json={"challenge_token": {"$var": "fourth"}, "code": "AAAAA-BBBBB"}),
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": OPERATOR}},
             "update": {"$set": {"is_active": False}}},
            post("c", "/auth/login/mfa", json={"challenge_token": {"$var": "fourth"}, "code": "CCCCC-DDDDD"}),
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": OPERATOR}},
             "update": {"$set": {"is_active": True}}},
            # Step-up needs a browser session and an enrolled authenticator.
            {"op": "token", "name": "access", "claims": {
                "sub": OPERATOR, "iss": "mist-config-guardian", "aud": "mist-config-guardian", "iat": 0, "exp": 30}},
            post("d", "/account/mfa/step-up", json={"code": "123456"}, bearer={"$var": "access"}),
            {**post("d", "/account/totp", json={"password": PASSWORD}, bearer={"$var": "access"}), "method": "DELETE"},
            login("e", "viewer@example.net"),
            send("e", "POST", "/account/mfa/step-up", json={"code": "123456"}),
            send("e", "DELETE", "/account/totp", json={"password": PASSWORD}),
            get("e", "/account/profile"),
        ],
    }

    passkeys = {
        "name": "registering passkeys and managing them",
        "steps": [
            staff(hash_password),
            login("a", "admin@example.net"),
            get("a", "/account/passkeys"),
            send("a", "POST", "/account/passkeys/options"),
            send("a", "POST", "/account/passkeys/options", json={"password": "wrong"}),
            registration("a", "r1"),
            create("laptop", "r1", ES256, LAPTOP, attachment="platform"),
            register("a", "r1", "laptop", name="  Laptop  "),
            register("a", "r1", "laptop"),
            registration("a", "r2"),
            create("key_elsewhere", "r2", ED25519, TOKEN, fmt="packed", attachment="cross-platform",
                   transports=["usb", "nfc"], origin="https://evil.example.com"),
            register("a", "r2", "key_elsewhere"),
            registration("a", "r3"),
            create("key", "r3", ED25519, TOKEN, fmt="packed", attachment="cross-platform",
                   transports=["usb", "nfc", 7], be=True, bs=True),
            register("a", "r3", "key", name=None),
            registration("a", "r4"),
            create("hello_backed_up", "r4", RS256, HELLO, bs=True),
            register("a", "r4", "hello_backed_up"),
            registration("a", "r5"),
            create("hello_tampered", "r5", RS256, HELLO, fmt="packed", tamper=True),
            register("a", "r5", "hello_tampered"),
            registration("a", "r6"),
            create("hello_wrong_type", "r6", RS256, HELLO, type="webauthn.get"),
            register("a", "r6", "hello_wrong_type"),
            registration("a", "r7"),
            create("hello_attachment", "r7", RS256, HELLO, fmt="packed", attachment="nonsense"),
            register("a", "r7", "hello_attachment"),
            register("a", "r7", "hello_attachment"),
            registration("a", "r8"),
            create("hello", "r8", RS256, HELLO, fmt="packed"),
            register("a", "r8", "hello", name="Windows Hello"),
            # Security keys that attest with a certificate.
            registration("a", "r10"),
            create("u2f_tampered", "r10", ES256_OTHER, U2F_KEY, fmt="fido-u2f", attestation_key=ATTESTATION,
                   attachment="cross-platform", tamper=True),
            register("a", "r10", "u2f_tampered"),
            registration("a", "r11"),
            create("u2f_ed25519", "r11", ED25519, U2F_KEY, fmt="fido-u2f", attestation_key=ATTESTATION),
            register("a", "r11", "u2f_ed25519"),
            registration("a", "r12"),
            create("u2f", "r12", ES256_OTHER, U2F_KEY, fmt="fido-u2f", attestation_key=ATTESTATION,
                   attachment="cross-platform", transports=["usb"]),
            register("a", "r12", "u2f", name="Old key"),
            registration("a", "r13"),
            create("yubikey", "r13", ES256, YUBIKEY, fmt="packed", attestation_key=ATTESTATION,
                   attachment="cross-platform", transports=["usb", "nfc"]),
            register("a", "r13", "yubikey", name="YubiKey"),
            registration("a", "r14"),
            create("unsupported", "r14", ES256, "dHBt", fmt="tpm"),
            register("a", "r14", "unsupported"),
            send("a", "POST", "/account/passkeys", json={"challenge_token": "nope", "credential": {}}),
            send("a", "POST", "/account/passkeys", json={"challenge_token": {"$var": "r7_token"}, "credential": []}),
            registration("a", "r9"),
            get("a", "/account/passkeys", save={"newest": "items.0.id", "oldest": "items.4.id"}),
            get("a", "/auth/me"),
            send("a", "PATCH", "/account/passkeys/not-an-id", json={"name": ""}),
            send("a", "PATCH", "/account/passkeys/65a1f00000000000000000ff", json={"name": "Desk"}),
            send("a", "PATCH", "/account/passkeys/{newest}", json={"name": "   "}),
            send("a", "PATCH", "/account/passkeys/{oldest}", json={"name": " Work laptop "}),
            send("a", "DELETE", "/account/passkeys/{newest}", json={"password": "wrong"}),
            send("a", "DELETE", "/account/passkeys/{newest}", json={"password": PASSWORD}),
            send("a", "DELETE", "/account/passkeys/{newest}", json={"password": PASSWORD}),
            send("a", "DELETE", "/account/passkeys/not-an-id"),
            get("a", "/account/passkeys"),
            get("b", "/account/passkeys"),
        ],
    }

    passkey_sign_in = {
        "name": "signing in with a passkey",
        "steps": [
            staff(hash_password),
            login("a", "admin@example.net"),
            registration("a", "r1"),
            create("laptop", "r1", ES256, LAPTOP),
            register("a", "r1", "laptop"),
            registration("a", "r2"),
            create("key", "r2", ED25519, TOKEN, attachment="cross-platform"),
            register("a", "r2", "key"),
            registration("a", "spare"),
            send("a", "POST", "/auth/logout"),
            # The operator has an authenticator: adding a passkey takes a fresh step-up.
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": OPERATOR}}, "update": {"$set": {
                "totp": {"encrypted_secret": seal(KNOWN_SECRET), "confirmed_at": {"$now": -60},
                         "recovery_code_hashes": [], "recovery_codes_viewed_at": {"$now": -60}}}}},
            login("o", "operator@example.net", save={"challenge": "challenge_token"}),
            totp("code", KNOWN_SECRET),
            post("o", "/auth/login/mfa", json={"challenge_token": {"$var": "challenge"}, "code": {"$var": "code"}}),
            registration("o", "r3"),
            create("phone", "r3", ES256_OTHER, PHONE, be=True, bs=True),
            register("o", "r3", "phone", name="Phone"),
            {"op": "shift", "collection": "user_sessions", "filter": {}, "fields": ["mfa_verified_at"],
             "minutes": -11},
            send("o", "POST", "/account/passkeys/options", json={"password": PASSWORD}),
            # Passwordless sign-in.
            post("b", "/auth/passkey/verify", json={"challenge_token": "x"}),
            sign_in_options("b", "s1"),
            assertion("laptop_1", "s1", ES256, LAPTOP, sign_count=1),
            verify("b", "s1", "laptop_1"),
            get("b", "/auth/me"),
            verify("b", "s1", "laptop_1"),
            sign_in_options("c", "s2"),
            assertion("laptop_again", "s2", ES256, LAPTOP, sign_count=1),
            verify("c", "s2", "laptop_again"),
            sign_in_options("c", "s3"),
            assertion("key_unverified", "s3", ED25519, TOKEN, uv=False),
            verify("c", "s3", "key_unverified"),
            sign_in_options("d", "s4"),
            assertion("key_tampered", "s4", ED25519, TOKEN, tamper=True),
            verify("d", "s4", "key_tampered"),
            sign_in_options("d", "s5"),
            assertion("unknown", "s5", ED25519, "dW5rbm93bg"),
            verify("d", "s5", "unknown"),
            sign_in_options("d", "s6"),
            assertion("elsewhere", "s6", ES256, LAPTOP, sign_count=5, rp_id="evil.example.com"),
            verify("d", "s6", "elsewhere"),
            sign_in_options("d", "s7"),
            assertion("old_challenge", "s7", ES256, LAPTOP, sign_count=5, challenge="AAAA"),
            verify("d", "s7", "old_challenge"),
            sign_in_options("d", "s8"),
            assertion("registration_options", "s8", ES256, LAPTOP, sign_count=5),
            {**verify("d", "s8", "registration_options"),
             "json": {"challenge_token": {"$var": "spare_token"}, "credential": {"$var": "registration_options"}}},
            # Without user verification, an account with an authenticator is asked for its code.
            sign_in_options("e", "s9"),
            assertion("phone_unverified", "s9", ES256_OTHER, PHONE, uv=False, be=True, bs=True, sign_count=3),
            verify("e", "s9", "phone_unverified"),
            sign_in_options("e", "s10"),
            assertion("phone", "s10", ES256_OTHER, PHONE, be=True, bs=True, sign_count=4),
            verify("e", "s10", "phone"),
            get("e", "/auth/me"),
            send("e", "DELETE", "/account/totp", json={"password": PASSWORD}),
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": OPERATOR}},
             "update": {"$set": {"is_active": False}}},
            sign_in_options("f", "s11"),
            assertion("phone_inactive", "s11", ES256_OTHER, PHONE, be=True, bs=True, sign_count=9),
            verify("f", "s11", "phone_inactive"),
        ],
    }

    profile = {
        "name": "editing the profile",
        "steps": [
            staff(hash_password),
            send("b", "PATCH", "/account/profile", body="{", headers={"content-type": "application/json"}),
            send("b", "PATCH", "/account/profile", json={"clock": "25h"}),
            login("a", "viewer@example.net"),
            send("a", "PATCH", "/account/profile"),
            send("a", "PATCH", "/account/profile", body='{"clock": "12h"}'),
            send("a", "PATCH", "/account/profile", json=[]),
            send("a", "PATCH", "/account/profile", json={
                "display_name": "  ", "timezone": "Mars/Olympus_Mons", "clock": "25h", "landing_page": "home"}),
            send("a", "PATCH", "/account/profile", json={
                "display_name": "", "timezone": "", "clock": 12, "landing_page": 3}),
            send("a", "PATCH", "/account/profile", json={"display_name": "v" * 121, "timezone": "x" * 65}),
            send("a", "PATCH", "/account/profile", json={"timezone": "utc"}),
            send("a", "PATCH", "/account/profile", json={"display_name": 7, "timezone": ["UTC"]}),
            send("a", "PATCH", "/account/profile", json={}),
            send("a", "PATCH", "/account/profile", json={"display_name": "  Vera Viewer  ", "timezone": "America/New_York"}),
            send("a", "PATCH", "/account/profile", json={
                "display_name": "   ", "clock": "24h", "landing_page": "impact", "unknown": True}),
            send("a", "PATCH", "/account/profile", json={
                "display_name": None, "timezone": "Etc/GMT+5", "clock": None, "landing_page": None}),
            get("a", "/account/profile"),
            # An account stored before preferences existed starts from the defaults.
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": OPERATOR}},
             "update": {"$unset": {"preferences": ""}}},
            login("c", "operator@example.net"),
            get("c", "/account/profile"),
            send("c", "PATCH", "/account/profile", json={"landing_page": "restore"}),
            get("c", "/auth/me"),
        ],
    }

    email_change = {
        "name": "changing the email address",
        "steps": [
            staff(hash_password),
            send("b", "POST", "/account/email-change", json={}),
            send("b", "DELETE", "/account/email-change"),
            send("b", "POST", "/account/email-change/confirm", json={}),
            login("a", "viewer@example.net"),
            send("a", "POST", "/account/email-change", json={}),
            send("a", "POST", "/account/email-change", json={"new_email": "not-an-email", "password": ""}),
            send("a", "POST", "/account/email-change", json={"new_email": "new@example.net", "password": "wrong"}),
            send("a", "POST", "/account/email-change", json={"new_email": "Viewer@Example.NET", "password": PASSWORD}),
            send("a", "POST", "/account/email-change", json={"new_email": "admin@EXAMPLE.net", "password": PASSWORD}),
            send("a", "DELETE", "/account/email-change"),
            send("a", "POST", "/account/email-change/confirm", json={"token": "nothing-pending"}),
            send("a", "POST", "/account/email-change", json={"new_email": "First.Choice@Example.NET",
                                                             "password": PASSWORD},
                 save={"first": "confirmation_token"}, secrets={"confirmation_token": "email_token"}),
            get("a", "/account/profile"),
            # A second request replaces the first, whose token stops working.
            send("a", "POST", "/account/email-change", json={"new_email": "vera@example.net", "password": PASSWORD},
                 save={"second": "confirmation_token"}, secrets={"confirmation_token": "email_token"}),
            send("a", "POST", "/account/email-change/confirm", json={"token": {"$var": "first"}}),
            send("a", "POST", "/account/email-change/confirm", json={"token": ""}),
            send("a", "POST", "/account/email-change/confirm", json={"token": "t" * 513}),
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": VIEWER}},
             "update": {"$set": {"pending_email_change.expires_at": {"$now": -1}}}},
            send("a", "POST", "/account/email-change/confirm", json={"token": {"$var": "second"}}),
            send("a", "POST", "/account/email-change", json={"new_email": "vera@example.net", "password": PASSWORD},
                 save={"third": "confirmation_token"}, secrets={"confirmation_token": "email_token"}),
            # Someone else took the address in the meantime.
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": OPERATOR}},
             "update": {"$set": {"email": "vera@example.net"}}},
            send("a", "POST", "/account/email-change/confirm", json={"token": {"$var": "third"}}),
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": OPERATOR}},
             "update": {"$set": {"email": "operator@example.net"}}},
            send("a", "POST", "/account/email-change/confirm", json={"token": {"$var": "third"}}),
            send("a", "POST", "/account/email-change/confirm", json={"token": {"$var": "third"}}),
            login("c", "vera@example.net"),
            login("d", "viewer@example.net"),
            send("a", "POST", "/account/email-change", json={"new_email": "later@example.net", "password": PASSWORD},
                 secrets={"confirmation_token": "email_token"}),
            send("a", "DELETE", "/account/email-change"),
            send("a", "DELETE", "/account/email-change"),
        ],
    }

    password = {
        "name": "changing the password",
        "steps": [
            staff(hash_password),
            send("z", "POST", "/account/password", json={}),
            login("a", "operator@example.net"),
            login("b", "operator@example.net"),
            login("c", "operator@example.net"),
            send("a", "POST", "/account/password", json={}),
            send("a", "POST", "/account/password", json={"current_password": "", "new_password": "short"}),
            send("a", "POST", "/account/password", json={"current_password": PASSWORD, "new_password": "n" * 1025}),
            send("a", "POST", "/account/password", json={"current_password": "wrong",
                                                         "new_password": "a brand new passphrase"}),
            send("a", "POST", "/account/password", json={"current_password": PASSWORD,
                                                         "new_password": "a brand new passphrase"}),
            get("a", "/auth/me"),
            get("b", "/auth/me"),
            send("c", "POST", "/account/password", json={"current_password": PASSWORD, "new_password": "x" * 12}),
            login("d", "operator@example.net"),
            login("d", "operator@example.net", password="a brand new passphrase"),
            # With an authenticator enrolled, a session that has not stepped up recently is refused first.
            login("e", "admin@example.net"),
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": ADMIN}}, "update": {"$set": {
                "totp": {"encrypted_secret": "v1:placeholder", "confirmed_at": {"$now": -60},
                         "recovery_code_hashes": [], "recovery_codes_viewed_at": {"$now": -60}}}}},
            send("e", "POST", "/account/password", json={}),
            send("e", "POST", "/account/password", body="{", headers={"content-type": "application/json"}),
            {"op": "update", "collection": "user_sessions", "filter": {"user_id": {"$oid": ADMIN}},
             "update": {"$set": {"mfa_verified_at": {"$now": -2}}}},
            send("e", "POST", "/account/password", json={"current_password": PASSWORD,
                                                         "new_password": "another long passphrase"}),
        ],
    }

    sessions = {
        "name": "listing and signing out sessions",
        "steps": [
            staff(hash_password),
            get("z", "/account/sessions"),
            send("z", "DELETE", "/account/sessions/not-an-id"),
            send("z", "POST", "/account/sessions/revoke-others"),
            login("b", "viewer@example.net", headers={"user-agent": SAFARI}),
            get("b", "/account/sessions", save={"b_session": "items.0.id"}),
            login("x", "admin@example.net"),
            get("x", "/account/sessions", save={"admin_session": "items.0.id"}),
            login("a", "viewer@example.net", headers={"user-agent": FIREFOX}),
            login("c", "viewer@example.net"),
            get("a", "/account/sessions"),
            send("a", "DELETE", "/account/sessions/not-an-id"),
            send("a", "DELETE", "/account/sessions/65a1f00000000000000000ff"),
            send("a", "DELETE", "/account/sessions/{admin_session}"),
            get("x", "/auth/me"),
            send("a", "DELETE", "/account/sessions/{b_session}"),
            send("a", "DELETE", "/account/sessions/{b_session}"),
            get("b", "/auth/me"),
            send("a", "POST", "/account/sessions/revoke-others"),
            get("c", "/auth/me"),
            send("a", "POST", "/account/sessions/revoke-others"),
            get("a", "/account/sessions"),
            get("x", "/account/sessions"),
        ],
    }

    administration = {
        "name": "listing, editing, deactivating and activating users",
        "steps": [
            staff(hash_password),
            get("z", "/users"),
            login("o", "operator@example.net"),
            get("o", "/users"),
            send("o", "PATCH", f"/users/{VIEWER}", json={"role": "operator"}),
            login("a", "admin@example.net"),
            login("v", "viewer@example.net"),
            get("a", "/users"),
            get("a", "/users", query={"role": "operator"}),
            get("a", "/users", query={"status": "deactivated"}),
            get("a", "/users", query={"q": "OPER"}),
            get("a", "/users", query={"q": "r@e"}),
            get("a", "/users", query={"q": "a.m"}),
            get("a", "/users", query={"q": "  "}),
            get("a", "/users", query={"skip": "1", "limit": "2"}),
            get("a", "/users", query={"skip": "9"}),
            get("a", "/users", query={"role": "operator", "status": "active", "q": "example"}),
            get("a", "/users", query={"limit": "0", "skip": "-1"}),
            get("a", "/users", query={"limit": "201", "role": "boss", "status": "gone"}),
            get("a", "/users", query={"limit": "ten", "skip": "1.5", "q": "x" * 121}),
            send("a", "PATCH", f"/users/{VIEWER}", json={"role": "boss", "display_name": ""}),
            send("a", "PATCH", "/users/not-an-id", json={"role": 3}),
            send("a", "PATCH", "/users/65a1f00000000000000000ff", json={"role": "viewer"}),
            send("a", "PATCH", f"/users/{VIEWER}", json={}),
            send("a", "PATCH", f"/users/{VIEWER}", json={"display_name": "   "}),
            send("a", "PATCH", f"/users/{VIEWER}", json={"display_name": "  Vera  ", "role": "operator"}),
            send("a", "PATCH", f"/users/{VIEWER}", json={"role": None, "display_name": None}),
            send("a", "PATCH", f"/users/{ADMIN}", json={"role": "operator"}),
            send("a", "POST", f"/users/{ADMIN}/deactivate"),
            # A second administrator can demote the first; the first then loses access.
            send("a", "PATCH", f"/users/{OPERATOR}", json={"role": "administrator"}),
            get("o", "/users", query={"limit": "1"}),
            send("o", "PATCH", f"/users/{ADMIN}", json={"role": "viewer"}),
            get("a", "/users"),
            send("o", "PATCH", f"/users/{ADMIN}", json={"role": "administrator"}),
            # Deactivation signs the account out everywhere and removes its passkeys.
            {"op": "insert", "collection": "webauthn_credentials", "documents": [{
                "_id": {"$oid": "65a1f00000000000000000c1"}, "created_at": {"$now": -60}, "updated_at": {"$now": -60},
                "user_id": {"$oid": VIEWER}, "credential_id": "Y3JlZA", "public_key": "cGs", "sign_count": 0,
                "transports": [], "name": "Laptop", "backed_up": False, "last_used_at": None}]},
            send("a", "POST", f"/users/{VIEWER}/deactivate"),
            get("v", "/auth/me"),
            login("v", "viewer@example.net"),
            send("a", "POST", f"/users/{VIEWER}/deactivate"),
            send("a", "POST", "/users/not-an-id/deactivate"),
            send("a", "POST", "/users/65a1f00000000000000000ff/deactivate"),
            send("a", "POST", f"/users/{VIEWER}/activate"),
            send("a", "POST", f"/users/{VIEWER}/activate"),
            send("a", "POST", "/users/65a1f00000000000000000ff/activate"),
            login("v", "viewer@example.net"),
            send("a", "POST", f"/users/{OPERATOR}/deactivate"),
            send("o", "POST", f"/users/{OPERATOR}/deactivate"),
            get("a", "/users", query={"role": "administrator"}),
        ],
    }

    invitations = {
        "name": "inviting users and accepting invitations",
        "steps": [
            staff(hash_password),
            send("z", "POST", "/users", json={"email": "x@example.net", "display_name": "X"}),
            post("z", "/users/accept-invitation", json={}),
            login("o", "operator@example.net"),
            send("o", "POST", "/users", json={"email": "x@example.net", "display_name": "X"}),
            login("a", "admin@example.net"),
            send("a", "POST", "/users", json={}),
            send("a", "POST", "/users", json={"email": "not-an-email", "display_name": "", "role": "boss"}),
            send("a", "POST", "/users", json={"email": "Admin@EXAMPLE.net", "display_name": "Again"}),
            # No mail settings and no public URL: the token comes back to the administrator.
            send("a", "POST", "/users", json={"email": "New.Person@Example.NET", "display_name": "  New Person "},
                 save={"first": "invitation_token", "newcomer": "user.id"},
                 secrets={"invitation_token": "invitation_token"}),
            send("a", "POST", "/users", json={"email": "new.person@example.net", "display_name": "Twice"}),
            get("a", "/users", query={"status": "invited"}),
            post("n", "/users/accept-invitation", json={"token": "", "password": "short", "display_name": ""}),
            post("n", "/users/accept-invitation", json={"token": "not-the-token", "password": PASSWORD}),
            post("n", "/users/accept-invitation", body='{"token": "x"}'),
            post("n", "/users/accept-invitation", json={"token": {"$var": "first"}, "password": "a chosen passphrase",
                                                        "display_name": "  Chosen Name  "}),
            post("n", "/users/accept-invitation", json={"token": {"$var": "first"}, "password": "a chosen passphrase"}),
            login("n", "new.person@example.net", password="a chosen passphrase"),
            send("a", "POST", "/users/{newcomer}/resend-invitation"),
            send("a", "POST", "/users/not-an-id/resend-invitation"),
            send("a", "POST", "/users/65a1f00000000000000000ff/resend-invitation"),
            # A resent invitation replaces the token; an expired one is refused.
            send("a", "POST", "/users", json={"email": "second@example.net", "display_name": "Second", "role": "operator"},
                 save={"second": "invitation_token", "second_id": "user.id"},
                 secrets={"invitation_token": "invitation_token"}),
            send("a", "POST", "/users/{second_id}/resend-invitation",
                 save={"second_again": "invitation_token"}, secrets={"invitation_token": "invitation_token"}),
            post("n", "/users/accept-invitation", json={"token": {"$var": "second"}, "password": PASSWORD}),
            {"op": "shift", "collection": "users", "filter": {"email": "second@example.net"},
             "fields": ["invitation_expires_at"], "minutes": -(7 * 24 * 60 + 1)},
            post("n", "/users/accept-invitation", json={"token": {"$var": "second_again"}, "password": PASSWORD}),
            # Deactivating a pending invitation revokes it; only a new invitation brings it back.
            send("a", "POST", "/users", json={"email": "third@example.net", "display_name": "Third"},
                 save={"third": "invitation_token", "third_id": "user.id"},
                 secrets={"invitation_token": "invitation_token"}),
            send("a", "POST", "/users/{third_id}/activate"),
            send("a", "POST", "/users/{third_id}/deactivate"),
            post("n", "/users/accept-invitation", json={"token": {"$var": "third"}, "password": PASSWORD}),
            send("a", "POST", "/users/{third_id}/activate"),
            send("a", "POST", "/users/{third_id}/resend-invitation",
                 save={"third_again": "invitation_token"}, secrets={"invitation_token": "invitation_token"}),
            post("n", "/users/accept-invitation", json={"token": {"$var": "third_again"}, "password": PASSWORD}),
            get("a", "/users", query={"q": "third"}),
            # Mail is configured, but no activation link can be built without a public URL.
            {"op": "mailer", "smtp": {"smtp_enabled": True, "smtp_security": "none",
                                      "smtp_from_address": "guardian@example.net"}},
            send("a", "POST", "/users", json={"email": "fourth@example.net", "display_name": "Fourth"},
                 secrets={"invitation_token": "invitation_token"}),
        ],
    }

    def invite(email: str, name: str = "Invitee", **extra: object) -> dict:
        return send("a", "POST", "/users", json={"email": email, "display_name": name},
                    secrets={"invitation_token": "invitation_token"}, **extra)

    mailer = {"smtp_enabled": True, "smtp_security": "none", "smtp_from_address": "guardian@example.net",
              "smtp_from_name": "Config, Guardian"}
    delivery = {
        "name": "delivering invitations by mail",
        "settings": {"PUBLIC_BASE_URL": "https://guardian.example.net/"},
        "steps": [
            staff(hash_password),
            login("a", "admin@example.net"),
            invite("nomail@example.net"),
            {"op": "mailer", "smtp": mailer},
            invite("one@example.net", "One", save_mail="one"),
            post("n", "/users/accept-invitation", json={"token": {"$var": "one"}, "password": PASSWORD}),
            send("a", "PATCH", f"/users/{ADMIN}", json={"display_name": "Zoë <Admin> & Co"}),
            invite("two@example.net"),
            {"op": "mailer", "smtp": mailer, "replies": {"rcpt": [550, "5.1.1 Mailbox unavailable"]}},
            invite("three@example.net"),
            {"op": "mailer", "smtp": mailer, "replies": {"mail": [553, "5.7.1 Sender not allowed"]}},
            invite("four@example.net"),
            {"op": "mailer", "smtp": mailer, "replies": {"data": [554, "5.3.0 No data accepted"]}},
            invite("five@example.net"),
            {"op": "mailer", "smtp": mailer, "replies": {"end": [552, "5.3.4 Message too big " + "x" * 220]}},
            invite("six@example.net"),
            {"op": "mailer", "smtp": mailer, "replies": {"end": "drop"}},
            invite("seven@example.net"),
            {"op": "mailer", "smtp": mailer, "closed": True},
            invite("eight@example.net"),
            {"op": "mailer", "smtp": {**mailer, "smtp_username": "relay"}},
            invite("nine@example.net"),
            {"op": "mailer", "smtp": {**mailer, "encrypted_smtp_password": "v1:not-a-sealed-value"}},
            invite("ten@example.net"),
            {"op": "mailer", "smtp": {**mailer, "encrypted_smtp_password": seal("hunter2", "smtp-password")}},
            invite("eleven@example.net"),
            {"op": "mailer", "smtp": {**mailer, "smtp_enabled": False}},
            invite("twelve@example.net"),
            {"op": "mailer", "smtp": mailer},
            send("a", "POST", "/users/65a1f00000000000000000ff/resend-invitation"),
            get("a", "/users", query={"q": "twelve"}, save={"twelve": "items.0.id"}),
            send("a", "POST", "/users/{twelve}/resend-invitation", save_mail="twelve_token"),
            post("n", "/users/accept-invitation", json={"token": {"$var": "twelve_token"}, "password": PASSWORD}),
        ],
    }

    single_origin = {
        "name": "an activation link built from the only allowed origin",
        "settings": {"CORS_ORIGINS": "https://app.example.net/", "APP_NAME": "Gardien des configurations"},
        "steps": [
            staff(hash_password),
            login("a", "admin@example.net", headers={"origin": "https://app.example.net"}),
            invite("solo@example.net", headers={"origin": "https://app.example.net"}),
            {"op": "mailer", "smtp": {**mailer, "smtp_from_name": ""}},
            invite("mailed@example.net", headers={"origin": "https://app.example.net"}),
        ],
    }

    def put(path: str, body: object, client: str = "a", **extra: object) -> dict:
        return send(client, "PUT", path, json=body, **extra)

    ai_settings = {
        "name": "the AI impact provider settings",
        "steps": [
            staff(hash_password),
            login("a", "admin@example.net"),
            login("o", "operator@example.net"),
            get("n", "/settings/impact-ai"),
            get("o", "/settings/impact-ai"),
            put("/settings/impact-ai", {"enabled": True}, client="o"),
            # Reading creates the settings with every default.
            get("a", "/settings/impact-ai"),
            put("/settings/impact-ai", {"enabled": "maybe", "base_url": 5, "model": "m" * 256, "api_key": "",
                                        "clear_api_key": None}),
            put("/settings/impact-ai", {"enabled": 1.5, "base_url": "h" * 2049, "api_key": 7, "clear_api_key": 2}),
            put("/settings/impact-ai", ["enabled"]),
            {"op": "request", "client": "a", "method": "PUT", "path": f"{API}/settings/impact-ai", "csrf": True},
            put("/settings/impact-ai", {"enabled": "yes", "model": "gpt"}),
            put("/settings/impact-ai", {"enabled": True, "base_url": "https://ai.example.net", "model": "  "}),
            put("/settings/impact-ai", {"base_url": "ftp://ai.example.net", "model": "m"}),
            put("/settings/impact-ai", {"api_key": "sk-1234", "clear_api_key": "true"}),
            put("/settings/impact-ai", {"api_key": "sk-\u200b1234"}),
            put("/settings/impact-ai", {"api_key": "sk-caf\u00e9"}),
            # Valid, but nothing to authenticate with yet.
            put("/settings/impact-ai", {"enabled": True, "base_url": " https://ai.example.net/v1/// ",
                                        "model": " gpt-test "}),
            put("/settings/impact-ai", {"enabled": 1, "base_url": "https://ai.example.net/v1/", "model": "gpt-test",
                                        "api_key": "sk-test-key-1234"}),
            put("/settings/impact-ai", {"enabled": "off", "base_url": "", "model": ""}),
            put("/settings/impact-ai", {"enabled": 1.0, "base_url": "http://localhost:8080", "model": "local"}),
            # Clearing the key while enabling leaves nothing to authenticate with.
            put("/settings/impact-ai", {"enabled": True, "base_url": "http://localhost:8080", "model": "local",
                                        "clear_api_key": True}),
            put("/settings/impact-ai", {"clear_api_key": "on"}),
            put("/settings/impact-ai", {"enabled": True, "base_url": "http://localhost:8080", "model": "local"}),
            put("/settings/impact-ai", {"api_key": "ab", "base_url": "http://localhost:8080", "model": "local"}),
            get("a", "/settings/impact-ai"),
            # Without a public URL, no invitation link can be built, so mail cannot be enabled.
            put("/settings/smtp", {"enabled": True, "host": "mail.example.net", "from_address": "g@example.net"}),
            get("a", "/settings/smtp"),
        ],
    }

    def completion(content: object, **fields: object) -> dict:
        """A chat completion envelope as an OpenAI-compatible provider answers one."""
        envelope = {"id": "c1", "object": "chat.completion", "model": "gpt-test-2024",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": content},
                                 "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 3, "total_tokens": 15}}
        envelope.update(fields)
        return {"json": envelope}

    report = json.dumps({"action": "report", "peak_impact": "none", "current_impact": "none", "confidence": "low",
                         "summary": "capability probe", "evidence": []})
    chat = "POST /v1/chat/completions"
    saved = {"base_url": "{ai}/v1", "model": "gpt-test"}

    def test(body: object = None, client: str = "a") -> dict:
        return post(client, "/ai/settings/test", csrf=True, **({} if body is None else {"json": body}))

    ai_provider = {
        "name": "the AI provider settings, their connection test and the provider's models",
        "steps": [
            staff(hash_password),
            login("a", "admin@example.net"),
            login("o", "operator@example.net"),
            login("v", "viewer@example.net"),
            get("n", "/ai/settings"),
            get("o", "/ai/settings"),
            get("n", "/ai/status"),
            # Any role reads whether AI is on, which creates the settings with every default.
            get("v", "/ai/status"),
            get("a", "/ai/settings"),
            put("/ai/settings", {"enabled": True}, client="o"),
            put("/ai/settings", {"max_response_tokens": 255, "enabled": "maybe", "base_url": 5}),
            put("/ai/settings", {"max_response_tokens": 32_001, "model": "m" * 256, "api_key": "k" * 4097}),
            put("/ai/settings", {"max_response_tokens": 2.5, "automatic_summaries": "sometimes"}),
            put("/ai/settings", ["enabled"]),
            send("a", "PUT", "/ai/settings"),
            put("/ai/settings", {"enabled": True, "model": "gpt-test"}),
            put("/ai/settings", {"base_url": "ftp://ai.example.net", "model": "m"}),
            put("/ai/settings", {"api_key": "sk-1234", "clear_api_key": True}),
            put("/ai/settings", {"api_key": "sk-\u200b1234"}),
            put("/ai/settings", {"api_key": "sk-caf\u00e9"}),
            # A blank key is no key, so clearing in the same request is not a contradiction.
            put("/ai/settings", {"api_key": "   ", "clear_api_key": True, "max_response_tokens": 256}),
            # Nothing configured to test or list yet.
            test(),
            get("a", "/ai/models"),
            put("/ai/settings", {"enabled": True, "base_url": " {ai}/v1/// ", "model": " gpt-test ",
                                 "api_key": "sk-test-key-1234", "max_response_tokens": "2048",
                                 "automatic_summaries": "yes"}),
            get("v", "/ai/status"),
            get("a", "/ai/settings"),
            # The provider answers nothing at that path.
            test(),
            # Connected; the schema probe answers prose and the plain JSON probe a valid report.
            {"op": "provider", "routes": {chat: [completion("OK"), completion("Sure, here it is."),
                                                 completion(report)]}},
            test(),
            get("a", "/ai/settings"),
            # The saved form unchanged is the saved provider: it probes and records.
            {"op": "provider", "routes": {chat: [completion("OK", model=0), completion(report)]}},
            test(saved),
            get("a", "/ai/settings"),
            # Neither probe validates: nothing is kept.
            {"op": "provider", "routes": {chat: [completion("OK", model=5, usage={"prompt_tokens": 2.0}),
                                                 {"status": 500, "json": {"error": "boom"}},
                                                 completion(json.dumps({"action": "report"}))]}},
            test(),
            get("a", "/ai/settings"),
            # Failures the connection check reports.
            {"op": "provider", "routes": {chat: [{"status": 401, "json": {}}]}},
            test(),
            {"op": "provider", "routes": {chat: [{"status": 403, "body": "no"}, {"status": 429, "json": {}},
                                                 {"status": 503, "json": {}}, {"status": 302, "body": ""},
                                                 {"status": 418, "json": {}}]}},
            test(), test(), test(), test(), test(),
            {"op": "provider", "routes": {chat: [{"body": "not json"}, {"json": []}, {"json": {"choices": []}},
                                                 {"json": {"choices": [{"message": "OK"}]}},
                                                 completion(None), completion(["OK"]),
                                                 {"json": {"choices": [{"message": {"content": "OK"},
                                                                        "finish_reason": "x" * 33}]}}]}},
            test(), test(), test(), test(), test(), test(),
            # A provider that answers without a model or finish reason worth keeping is the configured model.
            {"op": "provider", "routes": {chat: [{"json": {"choices": [{"message": {"content": "OK"},
                                                                        "finish_reason": "x" * 33}]}},
                                                 completion(report)]}},
            # A JSON null body is no draft: the saved provider is tested.
            post("a", "/ai/settings/test", csrf=True, body="null", headers={"content-type": "application/json"}),
            test(client="o"),
            # Drafts: probed, never recorded on the settings, and never handed the saved key at another endpoint.
            {"op": "provider", "routes": {"POST /v2/chat/completions": [{"status": 401, "json": {}}],
                                          chat: [completion("OK", model="gpt-other")],
                                          "GET /v3/models": [{"json": {"data": ["m1"]}}]}},
            test({"base_url": "{ai}/v2", "model": "other"}),
            test({"base_url": " {ai}/v1/ ", "model": "gpt-other"}),
            test({"base_url": "{ai}/v3", "api_key": "sk-draft-9999"}),
            test({"base_url": "{ai}/v3", "api_key": "  ", "model": ""}),
            test({"base_url": "ftp://ai.example.net"}),
            test({"model": "gpt-test"}),
            test({"base_url": "{ai}/v1", "api_key": "sk-caf\u00e9"}),
            test({"base_url": "{ai}/v1", "model": 5, "api_key": 7}),
            test(["base_url"]),
            # The saved form with a key of its own, or at another endpoint, is a draft.
            test({"base_url": "{ai}/v1", "model": "gpt-test", "api_key": "sk-new-0000"}),
            test({"base_url": "{ai}/v2", "model": "gpt-test"}),
            get("a", "/ai/settings"),
            # Models: sorted, a bare name kept, an entry without a usable id dropped.
            {"op": "provider", "routes": {"GET /v1/models": [
                {"json": {"object": "list", "data": [
                    {"id": "b", "owned_by": "me", "context_length": 8192}, "a", {"id": ""}, 5, None,
                    {"id": "c", "owned_by": 3, "context_window": True},
                    {"id": "d", "context_window": 0, "context_length": 4096},
                    {"id": "e", "context_window": 4.5}]}},
                {"json": {"data": {"id": "x"}}}, {"json": {"models": []}}, {"body": "nope"},
                {"status": 401, "json": {}}],
                "GET /v3/models": [{"json": {"data": [{"id": "m2", "owned_by": "draft"}]}}]}},
            get("a", "/ai/models"), get("a", "/ai/models"), get("a", "/ai/models"), get("a", "/ai/models"),
            get("a", "/ai/models"),
            get("o", "/ai/models"),
            post("a", "/ai/models", csrf=True, json={"base_url": "{ai}/v3", "api_key": "sk-draft-9999"}),
            post("a", "/ai/models", csrf=True, json={"base_url": "{ai}/v4"}),
            post("a", "/ai/models", csrf=True),
            post("a", "/ai/models", csrf=True, json={"base_url": "mailto:x"}),
            # A record proved for another model no longer fits.
            put("/ai/settings", {"enabled": True, "base_url": "{ai}/v1", "model": "gpt-other"}),
            get("a", "/ai/settings"),
            # A key saved by the impact settings opens under its own context.
            {"op": "update", "collection": "application_configuration", "filter": {"key": "global"},
             "update": {"$set": {"encrypted_impact_ai_api_key": seal("sk-old-5678", "impact-ai-api-key")}}},
            {"op": "provider", "routes": {"GET /v1/models": [{"json": {"data": []}}]}},
            get("a", "/ai/models"),
            # A key that opens under neither context.
            {"op": "update", "collection": "application_configuration", "filter": {"key": "global"},
             "update": {"$set": {"encrypted_impact_ai_api_key": seal("sk-x", "smtp-password")}}},
            test(),
            get("a", "/ai/models"),
            test({"base_url": "{ai}/v1", "model": "gpt-third"}),
            post("a", "/ai/models", csrf=True, json={"base_url": "{ai}/v1"}),
            post("a", "/ai/models", csrf=True, json={"base_url": "{ai}/v3"}),
            # An endpoint without a model can list models but not be tested.
            {"op": "update", "collection": "application_configuration", "filter": {"key": "global"},
             "update": {"$set": {"impact_ai_model": "", "encrypted_impact_ai_api_key": None}}},
            test(),
            get("a", "/ai/models"),
            # A draft without a model is never the saved provider, even when the saved one has none either.
            test({"base_url": "{ai}/v1"}),
            {"op": "update", "collection": "application_configuration", "filter": {"key": "global"},
             "update": {"$set": {"impact_ai_base_url": ""}}},
            test(),
            get("a", "/ai/models"),
            # Clearing the key.
            put("/ai/settings", {"clear_api_key": "on"}),
            get("v", "/ai/status"),
        ],
    }

    smtp_settings = {
        "name": "the mail server settings and their connection test",
        "settings": {"PUBLIC_BASE_URL": "https://guardian.example.net/"},
        "steps": [
            staff(hash_password),
            login("a", "admin@example.net"),
            login("v", "viewer@example.net"),
            get("v", "/settings/smtp"),
            post("v", "/settings/smtp/test", csrf=True),
            post("n", "/settings/smtp/test"),
            # Testing before anything is stored creates the settings, and records the outcome.
            post("a", "/settings/smtp/test", csrf=True),
            get("a", "/settings/smtp"),
            put("/settings/smtp", {"port": "x", "security": "ssl", "host": None, "password": "p" * 1025,
                                   "from_name": "n" * 121, "from_address": "a" * 321, "username": "u" * 256}),
            put("/settings/smtp", {"port": 0, "security": None, "enabled": "maybe", "clear_password": []}),
            put("/settings/smtp", {"port": 70000}),
            put("/settings/smtp", {"port": 25.5}),
            put("/settings/smtp", {"port": None}),
            put("/settings/smtp", {"port": 99999999999999999999999}),
            put("/settings/smtp", {"enabled": True, "host": "  ", "from_address": "g@example.net"}),
            put("/settings/smtp", {"enabled": True, "host": "mail.example.net", "from_address": " "}),
            put("/settings/smtp", {"enabled": True, "host": "mail.example.net", "from_address": "g@example.net",
                                   "security": "none", "username": "relay"}),
            # Outside production an unencrypted server need not be on loopback.
            put("/settings/smtp", {"enabled": True, "host": "mail.example.net", "from_address": "g@example.net",
                                   "security": "none", "username": "  "}),
            put("/settings/smtp", {"enabled": "true", "host": " mail.example.net ", "port": " 2_525 ",
                                   "security": "starttls", "username": " relay ", "password": "hunter22",
                                   "from_address": " guardian@example.net ", "from_name": " Guardian "}),
            # A blank password, or none, leaves the stored one alone.
            put("/settings/smtp", {"host": "mail.example.net", "port": 2525.0, "password": ""}),
            put("/settings/smtp", {"host": "mail.example.net", "port": True, "security": "tls"}),
            put("/settings/smtp", {"host": "mail.example.net", "password": "", "clear_password": True}),
            put("/settings/smtp", {"host": "mail.example.net", "password": "pw", "clear_password": True}),
            get("a", "/settings/smtp"),
            put("/settings/smtp", {"enabled": False}),
            post("a", "/settings/smtp/test", csrf=True),
            {"op": "mailer", "smtp": {"smtp_enabled": True, "smtp_security": "none",
                                      "smtp_from_address": "guardian@example.net"}},
            post("a", "/settings/smtp/test", csrf=True),
            get("a", "/settings/smtp"),
            {"op": "mailer", "smtp": {"smtp_enabled": True, "smtp_security": "starttls",
                                      "smtp_from_address": "guardian@example.net"}},
            post("a", "/settings/smtp/test", csrf=True),
            {"op": "mailer", "smtp": {"smtp_enabled": True, "smtp_security": "none",
                                      "smtp_from_address": "guardian@example.net"}, "closed": True},
            post("a", "/settings/smtp/test", csrf=True),
            {"op": "mailer", "smtp": {"smtp_enabled": True, "smtp_security": "none", "smtp_username": "relay",
                                      "smtp_from_address": "guardian@example.net"}},
            post("a", "/settings/smtp/test", csrf=True),
            {"op": "mailer", "smtp": {"smtp_enabled": True, "smtp_security": "none",
                                      "smtp_from_address": "guardian@example.net",
                                      "encrypted_smtp_password": "v1:not-a-sealed-value"}},
            post("a", "/settings/smtp/test", csrf=True),
            # A password sealed for another purpose does not open as the mail password.
            {"op": "mailer", "smtp": {"smtp_enabled": True, "smtp_security": "none",
                                      "smtp_from_address": "guardian@example.net",
                                      "encrypted_smtp_password": seal("hunter2", "impact-ai-api-key")}},
            post("a", "/settings/smtp/test", csrf=True),
            get("a", "/settings/smtp"),
        ],
    }

    production_mail = {
        "name": "unencrypted mail in production only to a loopback address",
        "settings": {"PUBLIC_BASE_URL": "https://guardian.example.net/", "ENVIRONMENT": "production"},
        "steps": [
            staff(hash_password),
            login("a", "admin@example.net"),
            put("/settings/smtp", {"enabled": True, "host": "mail.example.net", "from_address": "g@example.net",
                                   "security": "none"}),
            put("/settings/smtp", {"enabled": True, "host": "localhost", "from_address": "g@example.net",
                                   "security": "none"}),
            put("/settings/smtp", {"enabled": True, "host": "::ffff:127.0.0.1", "from_address": "g@example.net",
                                   "security": "none"}),
            put("/settings/smtp", {"enabled": True, "host": " 127.0.0.1 ", "from_address": "g@example.net",
                                   "security": "none"}),
            put("/settings/smtp", {"enabled": True, "host": "::1", "from_address": "g@example.net",
                                   "security": "none"}),
            put("/settings/smtp", {"enabled": True, "host": "mail.example.net", "from_address": "g@example.net"}),
            # A stored configuration is checked again when it is used.
            {"op": "mailer", "smtp": {"smtp_enabled": True, "smtp_security": "none", "smtp_host": "192.0.2.1",
                                      "smtp_from_address": "guardian@example.net"}},
            post("a", "/settings/smtp/test", csrf=True),
            {"op": "mailer", "smtp": {"smtp_enabled": True, "smtp_security": "none",
                                      "smtp_from_address": "guardian@example.net"}},
            post("a", "/settings/smtp/test", csrf=True),
        ],
    }

    refused_mail = {
        "name": "a refused mail configuration stores nothing",
        "steps": [
            staff(hash_password),
            login("a", "admin@example.net"),
            put("/settings/smtp", {"enabled": True, "host": "mail.example.net", "from_address": "g@example.net"}),
        ],
    }

    org = "65a1f00000000000000000a1"
    other_org = "65a1f00000000000000000a2"
    missing_org = "65a1f00000000000000000a9"

    def organization(oid: str, mist_id: str, region: str = "global_01") -> dict:
        return {"_id": {"$oid": oid}, "created_at": {"$now": -900}, "updated_at": {"$now": -900},
                "mist_org_id": mist_id, "name": f"Org {mist_id}", "cloud_region": region, "status": "verified",
                "encrypted_service_token": seal("service-token-1234", "mist-api-credential"),
                "service_token_last_four": "1234"}

    def notification(oid: str, organization_id: str, minutes: int, **fields: object) -> dict:
        document = {"_id": {"$oid": oid}, "created_at": {"$now": minutes}, "updated_at": {"$now": minutes},
                    "organization_id": {"$oid": organization_id}, "user_id": None, "kind": "snapshot",
                    "severity": "ok", "title": "Snapshot completed", "body": "Captured 12 configuration objects.",
                    "target": "history", "target_params": {}, "mandatory": False, "read_by": [],
                    "dedupe_key": None}
        document.update(fields)
        return document

    feed = f"/organizations/{org}/notifications"
    notifications = {
        "name": "the notification feed and its read receipts",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations",
             "documents": [organization(org, "mist-one"), organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "notifications", "documents": [
                notification("65a1f00000000000000000b1", org, -60),
                notification("65a1f00000000000000000b2", org, -50, user_id={"$oid": VIEWER}, kind="approval",
                             severity="info", title="Approval requested", target="restore",
                             target_params={"tab": "approvals", "operation": "op-7"}),
                notification("65a1f00000000000000000b3", org, -40, user_id={"$oid": OPERATOR}, kind="restore",
                             severity="crit", title="Restore failed", mandatory=True),
                notification("65a1f00000000000000000b4", org, -30, kind="webhook", severity="warn",
                             title="Webhook delivery gap detected", target="settings",
                             target_params={"tab": "organizations"}, mandatory=True,
                             read_by=[{"user_id": {"$oid": VIEWER}, "read_at": {"$now": -20}}],
                             dedupe_key="webhook-gap:never"),
                notification("65a1f00000000000000000b5", other_org, -10),
            ]},
            login("v", "viewer@example.net"),
            login("o", "operator@example.net"),
            get("n", feed),
            get("n", f"{feed}/unread-count"),
            post("n", f"{feed}/read-all"),
            get("v", feed),
            get("v", feed, query={"unread_only": "true"}),
            get("v", feed, query={"unread_only": "YES", "skip": "0", "limit": "1"}),
            get("v", feed, query={"skip": "1", "limit": "1"}),
            get("v", feed, query={"skip": "5"}),
            get("v", feed, query={"unread_only": "maybe", "skip": "-1", "limit": "201"}),
            get("v", feed, query={"limit": "0", "skip": "x"}),
            get("v", "/organizations/not-an-id/notifications", query={"limit": "0"}),
            get("v", f"/organizations/{missing_org}/notifications", query={"limit": "0"}),
            get("v", f"/organizations/{other_org}/notifications"),
            get("v", f"{feed}/unread-count"),
            get("v", "/organizations/nope/notifications/unread-count"),
            get("v", f"/organizations/{missing_org}/notifications/unread-count"),
            post("v", f"{feed}/65a1f00000000000000000b1/read"),
            post("v", f"{feed}/65a1f00000000000000000b1/read", csrf=True),
            post("v", f"{feed}/65a1f00000000000000000b1/read", csrf=True),
            post("v", f"{feed}/65a1f00000000000000000b3/read", csrf=True),
            post("v", f"{feed}/65a1f00000000000000000b5/read", csrf=True),
            post("v", f"{feed}/not-an-id/read", csrf=True),
            post("v", "/organizations/nope/notifications/not-an-id/read", csrf=True),
            post("v", f"/organizations/{missing_org}/notifications/not-an-id/read", csrf=True),
            get("v", f"{feed}/unread-count"),
            post("v", f"{feed}/read-all", csrf=True),
            post("v", f"{feed}/read-all", csrf=True),
            get("v", feed),
            get("o", feed),
            post("o", f"{feed}/65a1f00000000000000000b3/read", csrf=True),
            post("o", f"/organizations/{other_org}/notifications/read-all", csrf=True),
            get("o", f"{feed}/unread-count"),
            # Service health shows only to someone signed in.
            get("n", "/system/health"),
            get("n", "/system/health", bearer="not-a-token"),
        ],
    }

    # The Mist organization a token belongs to, as MIST_ORG in gen_api.py, and another.
    mist_org = "a1b2c3d4-0000-4000-8000-00000000c0de"
    beta_org = "b2c3d4e5-0000-4000-8000-00000000beta"

    def privilege(org_id: object = mist_org, role: object = "read", scope: object = "org", **fields: object) -> dict:
        return {"scope": scope, "org_id": org_id, "role": role, **fields}

    def identity(*privileges: dict, **fields: object) -> dict:
        return {"json": {"email": "token@example.net", "privileges": list(privileges), **fields}}

    def mist_self(*answers: dict) -> dict:
        """Mist's ``GET /self`` answering each request in turn, the last answer repeated."""
        return {"op": "mist", "routes": {"GET /api/v1/self": list(answers)}}

    def onboard(token: str, **fields: object) -> dict:
        return send("a", "POST", "/organizations", json={"service_token": token, **fields})

    acme = "65a1f00000000000000000c1"
    stale = "65a1f00000000000000000c2"
    legacy = "65a1f00000000000000000c3"
    sealed_elsewhere = "65a1f00000000000000000c4"
    absent = "65a1f00000000000000000c9"

    def stored(oid: str, mist_id: str, name: str, token: str, context: str = "mist-api-credential",
               **fields: object) -> dict:
        document = {"_id": {"$oid": oid}, "created_at": {"$now": -900}, "updated_at": {"$now": -900},
                    "mist_org_id": mist_id, "name": name, "cloud_region": "global_01", "status": "verified",
                    "encrypted_service_token": seal(token, context), "service_token_last_four": token[-4:],
                    "credential_key_version": 1, "credential_verified_at": {"$now": -900},
                    "credential_error": None, "discovered_privileges": ["read", "org"],
                    "encrypted_webhook_secret": None, "webhook_secret_last_four": None,
                    "webhook_secret_rotated_at": None, "webhook_last_received_at": None,
                    "webhook_last_signature_valid": None, "initial_snapshot_completed_at": None,
                    "reconciliation_cron": "0 2 * * *", "configuration_retention_days": 365,
                    "monitoring_retention_days": 90, "approval_policy": {"enabled": False}}
        document.update(fields)
        return document

    onboarding = {
        "name": "onboarding an organization with a read-only token Mist verifies",
        "steps": [
            staff(hash_password),
            login("a", "admin@example.net"),
            login("o", "operator@example.net"),
            post("n", "/organizations", json={"service_token": "tok-1234"}),
            send("o", "POST", "/organizations", json={"service_token": "tok-1234"}),
            send("a", "POST", "/organizations", body="{", headers={"content-type": "application/json"}),
            send("a", "POST", "/organizations", json=[]),
            send("a", "POST", "/organizations", json={}),
            onboard("", cloud_region="mars", reconciliation_cron="", configuration_retention_days=0,
                    monitoring_retention_days=3651),
            onboard("t" * 2049, cloud_region=None, configuration_retention_days="12", monitoring_retention_days=1.5),
            onboard("tok\u200b1234"),
            onboard("tok\n1234", reconciliation_cron="x" * 121, configuration_retention_days=True),
            # Every way Mist can turn the token down. A token that can write is accepted by Rust and refused by
            # Python, on purpose, so it is tested in restore_execution.rs instead.
            onboard("tok-unscripted"),
            mist_self({"drop": True}),
            onboard("tok-dropped"),
            mist_self({"body": "<html>maintenance</html>"}),
            onboard("tok-not-json"),
            mist_self({"json": ["not", "an", "object"]}),
            onboard("tok-a-list"),
            mist_self({"status": 401, "json": {"detail": "Invalid token"}}),
            onboard("tok-refused"),
            mist_self(
                {"json": {"email": "token@example.net"}},
                identity(),
                identity(privilege(), privilege(beta_org)),
                identity(privilege(org_id=7), privilege(scope="site", org_id=beta_org)),
                identity(privilege(role="helpdesk")),
                identity(privilege(role=None)),
                {"json": {"email": "token@example.net", "privileges": "all"}},
            ),
            onboard("tok-no-privileges"),
            onboard("tok-no-org"),
            onboard("tok-two-orgs"),
            onboard("tok-site-only"),
            onboard("tok-helpdesk"),
            onboard("tok-no-role"),
            onboard("tok-privileges-not-a-list"),
            # Accepted: the organization is named by Mist, and site privileges beside it do not count.
            mist_self(
                identity(privilege(scope="site", org_id=beta_org, role="admin"),
                         privilege(role="Read", org_name="Acme Corp", name="ignored"),
                         privilege(role="viewer")),
                identity(privilege(role="Read", org_name="Acme Corp")),
                identity(privilege(org_id=beta_org, role="read_only", name="Beta Ltd", scope="org")),
                identity(privilege(org_id="c3d4e5f6-0000-4000-8000-0000000000c3", role="readonly")),
            ),
            onboard("tok-acme-abcd", cloud_region="emea_02", reconciliation_cron="  15 3 * * *  ",
                    configuration_retention_days=30, monitoring_retention_days=3650, unknown="ignored"),
            onboard("tok-acme-again"),
            onboard("ab"),
            onboard("tok-unnamed", configuration_retention_days="7"),
            get("a", "/organizations"),
            get("n", "/organizations"),
            get("o", "/organizations", query={"skip": "1", "limit": "1"}),
            get("o", "/organizations", query={"skip": "3"}),
            get("o", "/organizations", query={"skip": "-1", "limit": "201"}),
            get("o", "/organizations", query={"skip": "x", "limit": "0"}),
            get("o", "/organizations", query={"limit": "1.0"}),
        ],
    }

    managing = {
        "name": "reading, renaming and re-verifying a managed organization",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations", "documents": [
                stored(acme, mist_org, "Acme Corp", "tok-acme-1234"),
                stored(stale, beta_org, "Beta Ltd", "tok-beta-5678", cloud_region="europe"),
                stored(legacy, "c3d4e5f6-0000-4000-8000-0000000000c3", "Gamma", "tok-gamma-9012",
                       context="service-token"),
                stored(sealed_elsewhere, "d4e5f6a7-0000-4000-8000-0000000000d4", "Delta", "tok-delta-3456",
                       context="smtp-password"),
            ]},
            login("a", "admin@example.net"),
            login("o", "operator@example.net"),
            get("n", f"/organizations/{acme}"),
            get("o", f"/organizations/{acme}"),
            get("o", f"/organizations/{stale}"),
            get("o", "/organizations/not-an-id"),
            get("o", f"/organizations/{absent}"),
            # Settings.
            {"op": "request", "client": "o", "method": "PATCH", "path": f"{API}/organizations/{acme}", "csrf": True,
             "json": {"name": "Mine"}},
            {"op": "request", "client": "a", "method": "PATCH", "path": f"{API}/organizations/{absent}",
             "csrf": True, "json": {"name": "Ghost"}},
            {"op": "request", "client": "a", "method": "PATCH", "path": f"{API}/organizations/nope", "csrf": True,
             "json": {"name": ""}},
            {"op": "request", "client": "a", "method": "PATCH", "path": f"{API}/organizations/{acme}", "csrf": True,
             "json": {"name": "", "reconciliation_cron": "x" * 121, "configuration_retention_days": 0,
                      "monitoring_retention_days": "many"}},
            {"op": "request", "client": "a", "method": "PATCH", "path": f"{API}/organizations/{acme}", "csrf": True,
             "json": {"name": "n" * 161, "monitoring_retention_days": 3651, "configuration_retention_days": 2.5}},
            {"op": "request", "client": "a", "method": "PATCH", "path": f"{API}/organizations/{acme}", "csrf": True,
             "json": ["name"]},
            {"op": "request", "client": "a", "method": "PATCH", "path": f"{API}/organizations/{acme}", "csrf": True,
             "json": {}},
            {"op": "request", "client": "a", "method": "PATCH", "path": f"{API}/organizations/{acme}", "csrf": True,
             "json": {"name": "  Acme Europe  ", "reconciliation_cron": None, "configuration_retention_days": "60",
                      "monitoring_retention_days": 30.0, "status": "disabled"}},
            {"op": "request", "client": "a", "method": "PATCH", "path": f"{API}/organizations/{stale}", "csrf": True,
             "json": {"name": "   ", "reconciliation_cron": " */5 * * * * "}},
            # Re-verifying the stored token.
            send("o", "POST", f"/organizations/{acme}/verify"),
            send("a", "POST", f"/organizations/{absent}/verify"),
            send("a", "POST", "/organizations/nope/verify"),
            mist_self({"drop": True}, identity(privilege(org_id=beta_org)),
                      identity(privilege(role="read", org_name="Acme")), identity(privilege(role="admin"))),
            send("a", "POST", f"/organizations/{acme}/verify"),
            send("a", "POST", f"/organizations/{acme}/verify"),
            send("a", "POST", f"/organizations/{acme}/verify"),
            get("o", f"/organizations/{acme}"),
            send("a", "POST", f"/organizations/{sealed_elsewhere}/verify"),
            # A token sealed under the old context is moved to the current one when it is read, whatever Mist says.
            mist_self({"status": 500, "json": {}}),
            send("a", "POST", f"/organizations/{legacy}/verify"),
            # A region stored under its old name is sent to that region.
            mist_self(identity(privilege(org_id=beta_org, role="viewer"))),
            send("a", "POST", f"/organizations/{stale}/verify"),
            # Replacing the token.
            {"op": "request", "client": "o", "method": "PUT", "path": f"{API}/organizations/{acme}/service-token",
             "csrf": True, "json": {"service_token": "tok-new"}},
            {"op": "request", "client": "a", "method": "PUT",
             "path": f"{API}/organizations/{absent}/service-token", "csrf": True,
             "json": {"service_token": "tok-new"}},
            {"op": "request", "client": "a", "method": "PUT", "path": f"{API}/organizations/{acme}/service-token",
             "csrf": True, "json": {"service_token": ""}},
            {"op": "request", "client": "a", "method": "PUT", "path": f"{API}/organizations/{acme}/service-token",
             "csrf": True, "json": {"service_token": "caf\u00e9"}},
            {"op": "request", "client": "a", "method": "PUT", "path": f"{API}/organizations/{acme}/service-token",
             "csrf": True, "json": {}},
            {"op": "request", "client": "a", "method": "PUT", "path": f"{API}/organizations/nope/service-token",
             "csrf": True, "json": {"service_token": 12}},
            mist_self(identity(privilege(org_id=beta_org)),
                      identity(privilege(role="viewer", org_name="Renamed upstream"))),
            {"op": "request", "client": "a", "method": "PUT", "path": f"{API}/organizations/{acme}/service-token",
             "csrf": True, "json": {"service_token": "tok-beta-token"}},
            {"op": "request", "client": "a", "method": "PUT", "path": f"{API}/organizations/{sealed_elsewhere}/service-token",
             "csrf": True, "json": {"service_token": "tok-delta-fresh"}},
            {"op": "request", "client": "a", "method": "PUT", "path": f"{API}/organizations/{acme}/service-token",
             "csrf": True, "json": {"service_token": "xyz"}},
            # The webhook secret is shown once, when it is made.
            send("o", "POST", f"/organizations/{acme}/webhook-secret/rotate"),
            send("a", "POST", f"/organizations/{absent}/webhook-secret/rotate"),
            send("a", "POST", "/organizations/nope/webhook-secret/rotate"),
            send("a", "POST", f"/organizations/{acme}/webhook-secret/rotate", secrets={"secret": "webhook_secret"}),
            send("a", "POST", f"/organizations/{acme}/webhook-secret/rotate", secrets={"secret": "webhook_secret"}),
            get("o", f"/organizations/{acme}"),
            get("o", "/organizations"),
        ],
    }

    mist_cookies = ["csrftoken=csrf-one; Path=/; Secure", "sessionid=session-one; Path=/; HttpOnly; Secure"]

    def mist_login(client: str = "m", email: str = "admin@example.net", region: object = "global_01",
                   save: dict | None = None, **fields: object) -> dict:
        return post(client, "/auth/login/mist", save=save or {},
                    json={"email": email, "password": "mist password", "region": region, **fields})

    def mist_routes(login: list[dict], self_: list[dict] | None = None, logout: list[dict] | None = None) -> dict:
        routes = {"POST /api/v1/login": login}
        if self_ is not None:
            routes["GET /api/v1/self"] = self_
        if logout is not None:
            routes["POST /api/v1/logout"] = logout
        return {"op": "mist", "routes": routes}

    mist_sign_in = {
        "name": "signing in with a Mist account",
        "steps": [
            staff(hash_password),
            {"op": "update", "collection": "users", "filter": {"_id": {"$oid": OPERATOR}}, "update": {"$set": {
                "totp": {"encrypted_secret": seal(KNOWN_SECRET), "confirmed_at": {"$now": -60},
                         "recovery_code_hashes": [], "recovery_codes_viewed_at": {"$now": -60}}}}},
            post("m", "/auth/login/mist", json={}),
            post("m", "/auth/login/mist", json=[]),
            post("m", "/auth/login/mist", body="{", headers={"content-type": "application/json"}),
            post("m", "/auth/login/mist", json={"email": "not an address", "password": "", "region": "mars",
                                                "two_factor": ""}),
            post("m", "/auth/login/mist", json={"email": "admin@example.net", "password": "p" * 1025,
                                                "region": None, "two_factor": "1" * 65}),
            post("m", "/auth/login/mist", json={"email": "admin@example.net", "password": 12, "region": "global_01",
                                                "two_factor": 123456}),
            # Mist turns the sign-in down.
            mist_login(email="try1@example.net"),
            mist_routes([{"drop": True}]),
            mist_login(email="try2@example.net"),
            mist_routes([{"status": 400, "json": {"detail": "bad"}, "cookies": mist_cookies}]),
            mist_login(email="try3@example.net", two_factor="123456"),
            mist_routes([{"json": {"two_factor_required": True, "two_factor_passed": False},
                          "cookies": mist_cookies}]),
            mist_login(email="try4@example.net"),
            mist_routes([{"json": {"two_factor_required": True}}]),
            mist_login(email="try5@example.net"),
            mist_routes([{"cookies": ["csrftoken=csrf-only; Path=/"]}]),
            mist_login(email="try6@example.net"),
            mist_routes([{"json": [], "cookies": ["sessionid.eu=s; Path=/"]}]),
            mist_login(email="try7@example.net", region="emea_01"),
            mist_routes([{"json": {}, "cookies": mist_cookies}], [{"status": 403, "json": {}}]),
            mist_login(),
            mist_routes([{"body": "", "cookies": mist_cookies}], [{"json": {"email": ""}}]),
            mist_login(),
            mist_routes([{"cookies": mist_cookies}], [{"json": ["admin@example.net"]}]),
            mist_login(),
            mist_routes([{"cookies": mist_cookies}], [{"json": {"email": "someone@example.net"}}]),
            mist_login(),
            mist_routes([{"cookies": mist_cookies}],
                        [{"json": {"email": "admin@example.net", "two_factor_required": 1,
                                   "two_factor_passed": 1}}]),
            mist_login(),
            # Mist ends the session while reading who signed in.
            mist_routes([{"cookies": mist_cookies}],
                        [{"json": {"email": "admin@example.net"}, "cookies": ["sessionid=; Max-Age=0; Path=/"]}]),
            mist_login(),
            # Mist signs in someone this service has no active account for.
            mist_routes([{"cookies": mist_cookies}], [{"json": {"email": "nobody@example.net"}}]),
            mist_login(email="nobody@example.net"),
            mist_routes([{"cookies": mist_cookies}], [{"json": {"email": "gone@example.net"}}]),
            mist_login(email="gone@example.net"),
            # Signed in: regional cookie names, a CSRF token Mist changes, and a sign-out Mist drops.
            mist_routes([{"json": {"two_factor_required": False},
                          "cookies": ["csrftoken.eu=csrf-eu; Path=/", "sessionid.eu=session-eu; Path=/"]}],
                        [{"json": {"email": "Admin@Example.net", "two_factor_required": True,
                                   "two_factor_passed": True},
                          "cookies": ["csrftoken.eu=csrf-eu-2; Path=/", "extra=1; Path=/"]}],
                        [{"drop": True}]),
            mist_login(email="ADMIN@example.net", region="emea_03", two_factor="654321"),
            get("m", "/auth/me"),
            # An account with an authenticator still takes its second factor.
            mist_routes([{"cookies": mist_cookies}], [{"json": {"email": "operator@example.net"}}]),
            mist_login("t", email="operator@example.net", region="apac_01",
                       save={"challenge": "challenge_token"}),
            totp("code", KNOWN_SECRET),
            post("t", "/auth/login/mfa", json={"challenge_token": {"$var": "challenge"}, "code": {"$var": "code"}}),
            get("t", "/auth/me"),
        ],
    }

    def forwarded(client: str, address: str, **extra: object) -> dict:
        return login(client, "viewer@example.net", headers={"x-forwarded-for": address}, **extra)

    proxy_steps = [
        staff(hash_password),
        forwarded("a", "203.0.113.9"),
        forwarded("b", "203.0.113.9, 198.51.100.2, 127.0.0.1"),
        forwarded("c", "[2001:db8::1]:443, 10.1.2.3:8080"),
        forwarded("d", "not-an-address"),
        forwarded("e", "127.0.0.1, 127.0.0.1"),
        forwarded("f", ""),
        login("g", "viewer@example.net", password="wrong", headers={"x-forwarded-for": "192.0.2.77"}),
        get("a", "/account/sessions"),
    ]
    behind_proxy = {"name": "the client address a trusted proxy forwards", "steps": proxy_steps}
    trusted_network = {"name": "the client address when only a proxy network is trusted",
                       "settings": {"FORWARDED_ALLOW_IPS": "10.0.0.0/8, 192.168.0.0/16"}, "steps": proxy_steps}
    trusting_all = {"name": "the client address when every proxy is trusted",
                    "settings": {"FORWARDED_ALLOW_IPS": "*"}, "steps": proxy_steps}

    # Configuration history: a catalogue of stable objects and their immutable versions.
    def logical(oid: str, object_type: str, name: str, minutes: int, organization_id: str = org,
                site: object = None, **fields: object) -> dict:
        document = {"_id": {"$oid": oid}, "created_at": {"$now": minutes - 600}, "updated_at": {"$now": minutes},
                    "organization_id": {"$oid": organization_id}, "scope": "site" if site else "org",
                    "object_type": object_type, "source_key": f"{object_type}:{oid}",
                    "current_mist_id": f"mist-{oid[-4:]}", "site_mist_id": site, "name": name,
                    "is_deleted": False, "current_version": 1}
        document.update(fields)
        return document

    def version(oid: str, logical_id: str, number: int, event: str, configuration: dict, minutes: int,
                organization_id: str = org, **fields: object) -> dict:
        document = {"_id": {"$oid": oid}, "organization_id": {"$oid": organization_id},
                    "logical_object_id": {"$oid": logical_id}, "incarnation_id": {"$oid": "65a1f00000000000000000ee"},
                    "snapshot_id": None, "version": number, "event": event, "configuration": configuration,
                    "configuration_hash": hashlib.sha256(repr(configuration).encode()).hexdigest(),
                    "changed_fields": [], "references": [], "is_deleted": False, "observed_at": {"$now": minutes},
                    "actor": None, "audit_id": None}
        document.update(fields)
        return document

    paris, lyon, nowhere = "site-paris", "site-lyon", "site-gone"
    wlan = "65a1f00000000000000000d1"
    catalogue = f"/organizations/{org}/objects"
    history = {
        "name": "configuration history: the catalogue, its facets, an object and its versions",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations",
             "documents": [organization(org, "mist-one"), organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "logical_objects", "documents": [
                logical(wlan, "wlans", "Guest Wi-Fi", -30, current_version=3),
                logical("65a1f00000000000000000d2", "rftemplates", "a.b template", -30),
                logical("65a1f00000000000000000d3", "rftemplates", "axb template", -45),
                logical("65a1f00000000000000000d4", "site_wlans", "Lobby (5 GHz)", -10, site=paris),
                logical("65a1f00000000000000000d5", "site_wlans", "Lobby", -20, site=lyon),
                logical("65a1f00000000000000000d6", "site_settings", "Settings", -20, site=nowhere),
                logical("65a1f00000000000000000d7", "networktemplates", "Old campus", -5, is_deleted=True,
                        current_version=2),
                logical("65a1f00000000000000000d8", "sites", "Paris", -60, current_mist_id=paris),
                logical("65a1f00000000000000000d9", "sites", "lyon", -60, current_mist_id=lyon),
                logical("65a1f00000000000000000da", "sites", "Échirolles", -60, current_mist_id="site-echirolles",
                        is_deleted=True),
                logical("65a1f00000000000000000db", "site_wlans", "Hall", -15, site="site-echirolles",
                        is_deleted=True),
                logical("65a1f00000000000000000dc", "wlans", "Other org", -1, organization_id=other_org),
            ]},
            {"op": "insert", "collection": "object_versions", "documents": [
                version("65a1f00000000000000000e1", wlan, 1, "initial", {"ssid": "Guest", "enabled": True}, -300),
                version("65a1f00000000000000000e2", wlan, 2, "updated",
                        {"ssid": "Guest", "enabled": False,
                         "auth": {"type": "psk", "psk": {"$encrypted": seal("guest-pass", "snapshot:auth.psk"),
                                                         "$fingerprint": "f" * 64}},
                         "radius": [{"host": "10.0.0.1", "secret": {"$encrypted": seal("r", "snapshot:radius.0")}},
                                    {"host": "10.0.0.2", "secret": {"$encrypted": 7, "note": "not a marker"}}],
                         "tags": ["a", 1, None, 2.5], "nested": {"deeper": {"$encrypted": "v1:x"}}},
                        -200, changed_fields=["enabled", "auth"], actor="admin@example.net", audit_id="audit-2"),
                version("65a1f00000000000000000e3", wlan, 3, "restored", {"ssid": "Guest", "enabled": True}, -100,
                        changed_fields=["enabled"], actor="guardian"),
                version("65a1f00000000000000000e4", "65a1f00000000000000000d7", 1, "created", {"name": "x"}, -90),
                version("65a1f00000000000000000e5", "65a1f00000000000000000d7", 2, "deleted", {"name": "x"}, -5,
                        is_deleted=True),
                # A version filed under another organization does not belong to this object's timeline.
                version("65a1f00000000000000000e6", wlan, 4, "updated", {}, -1, organization_id=other_org),
            ]},
            login("v", "viewer@example.net"),
            get("n", catalogue),
            get("v", catalogue),
            get("v", catalogue, query={"include_deleted": "true"}),
            get("v", catalogue, query={"include_deleted": "1", "sort": "name", "direction": "asc"}),
            get("v", catalogue, query={"sort": "object_type", "direction": "asc", "skip": "1", "limit": "3"}),
            get("v", catalogue, query={"sort": "site_mist_id"}),
            get("v", catalogue, query={"sort": "current_version", "include_deleted": "yes"}),
            get("v", catalogue, query={"sort": "updated_at", "direction": "asc"}),
            get("v", catalogue, query={"scope": "site"}),
            get("v", catalogue, query={"scope": "org", "object_type": "rftemplates"}),
            get("v", catalogue, query={"site_id": paris}),
            get("v", catalogue, query={"object_type": "", "site_id": "", "q": "   "}),
            # Free text is searched for literally, in any case, in a name, a type or a Mist id.
            get("v", catalogue, query={"q": "a.b"}),
            get("v", catalogue, query={"q": " LOBBY (5 "}),
            get("v", catalogue, query={"q": "mist-00d3"}),
            get("v", catalogue, query={"q": "SITE-LY"}),
            get("v", catalogue, query={"q": "templates"}),
            get("v", catalogue, query={"q": "["}),
            get("v", catalogue, query={"skip": "50"}),
            get("v", catalogue, query={"limit": "500", "skip": "0"}),
            get("v", catalogue, query={"scope": "global", "include_deleted": "maybe", "sort": "mist_id",
                                       "direction": "up", "skip": "-1", "limit": "501"}),
            get("v", catalogue, query={"limit": "0", "skip": "x"}),
            get("v", "/organizations/not-an-id/objects", query={"limit": "x"}),
            get("v", f"/organizations/{missing_org}/objects"),
            get("v", f"/organizations/{missing_org}/objects", query={"limit": "0"}),
            get("v", f"/organizations/{other_org}/objects"),
            get("n", f"{catalogue}/facets"),
            get("v", f"{catalogue}/facets"),
            get("v", f"{catalogue}/facets", query={"include_deleted": "on"}),
            get("v", f"{catalogue}/facets", query={"include_deleted": "perhaps"}),
            get("v", "/organizations/nope/objects/facets", query={"include_deleted": "perhaps"}),
            get("v", f"/organizations/{missing_org}/objects/facets"),
            get("v", f"/organizations/{other_org}/objects/facets"),
            get("n", f"{catalogue}/{wlan}"),
            get("v", f"{catalogue}/{wlan}"),
            get("v", f"{catalogue}/65a1f00000000000000000d7"),
            get("v", f"{catalogue}/65a1f00000000000000000dc"),
            get("v", f"{catalogue}/65a1f00000000000000000ff"),
            get("v", f"{catalogue}/not-an-id"),
            get("v", "/organizations/nope/objects/not-an-id"),
            get("v", f"/organizations/{missing_org}/objects/{wlan}"),
            get("n", f"{catalogue}/{wlan}/versions"),
            get("v", f"{catalogue}/{wlan}/versions"),
            get("v", f"{catalogue}/65a1f00000000000000000d7/versions"),
            get("v", f"{catalogue}/65a1f00000000000000000d2/versions"),
            get("v", f"{catalogue}/65a1f00000000000000000dc/versions"),
            get("v", f"/organizations/{other_org}/objects/65a1f00000000000000000dc/versions"),
            get("v", f"{catalogue}/not-an-id/versions"),
            get("v", "/organizations/nope/objects/not-an-id/versions"),
            get("v", f"/organizations/{missing_org}/objects/{wlan}/versions"),
        ],
    }

    # Comparing two versions: the structured diff, the raw documents side by side, and the downloads.
    first, second, wide, deleted_version, foreign = (
        "65a1f00000000000000000f1", "65a1f00000000000000000f2", "65a1f00000000000000000f3",
        "65a1f00000000000000000f4", "65a1f00000000000000000f5")
    guest = {"ssid": "Guest", "enabled": True, "vlan_id": 10, "modified_time": 1700000000, "band_24": {"power": 10},
             "auth": {"type": "psk", "psk": {"$encrypted": seal("guest-pass", "snapshot:auth.psk"),
                                             "$fingerprint": "a" * 64}},
             "radius": [{"host": "10.0.0.1", "secret": {"$encrypted": seal("r1", "snapshot:radius.0.secret")}}],
             "port_usages": [{"name": "uplink", "mode": "trunk"}, {"name": "ap", "mode": "access"}],
             "tags": ["a", "b", "c"], "notes": "x" * 130, "image1_url": "https://example.net/1.png"}
    changed = {"ssid": "Guest 2", "enabled": False, "modified_time": 1700000999, "band_24": {"power": 12},
               "auth": {"type": "psk", "psk": {"$encrypted": seal("other-pass", "snapshot:auth.psk"),
                                               "$fingerprint": "b" * 64}},
               "radius": [{"host": "10.0.0.1", "secret": {"$encrypted": seal("r2", "snapshot:radius.0.secret")}}],
               "port_usages": [{"name": "ap", "mode": "access"}, {"name": "uplink", "mode": "trunk"},
                               {"name": "camera", "mode": "access", "poe": True}],
               "tags": ["c", "b", "a"], "notes": "short", "dns": ["1.1.1.1"], "a/b~c": {}, "image1_url": "changed"}
    small = "65a1f00000000000000000f6"
    small_change = {**guest, "ssid": "Guest!", "tags": ["a", "c", "b"], "vlan_id": 10.0,
                    "auth": {"type": "psk", "psk": {"$encrypted": "v1:unreadable"}},
                    "radius": [{"host": "10.0.0.1", "secret": {"$encrypted": seal("r1", "snapshot:radius.0.secret")}}],
                    "port_usages": [{"name": "uplink", "mode": "trunk"}]}
    many = {f"field_{i:02d}": i for i in range(20)} | {"acl_policies": [{"id": i} for i in range(9)]}
    diff = f"/organizations/{org}/diff"
    pair = {"from_version_id": first, "to_version_id": second}
    diffs = {
        "name": "comparing two versions: the structured diff, the raw view and the downloads",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations",
             "documents": [organization(org, "mist-one"), organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "object_versions", "documents": [
                version(first, wlan, 1, "initial", guest, -300),
                version(second, wlan, 2, "updated", changed, -200, actor="admin@example.net"),
                version(wide, wlan, 3, "updated", many, -100),
                version(deleted_version, wlan, 4, "deleted", {}, -50, is_deleted=True),
                version(foreign, wlan, 1, "initial", guest, -300, organization_id=other_org),
                version(small, wlan, 5, "restored", small_change, -10),
            ]},
            login("v", "viewer@example.net"),
            get("n", diff, query=pair),
            get("v", diff, query=pair),
            get("v", diff, query={"from_version_id": second, "to_version_id": first}),
            get("v", diff, query={**pair, "include_entries": "false"}),
            get("v", diff, query={**pair, "sections": " auth , ,radius,nothing"}),
            get("v", diff, query={**pair, "sections": ""}),
            get("v", diff, query={"from_version_id": first, "to_version_id": first}),
            get("v", diff, query={"from_version_id": first, "to_version_id": small}),
            get("v", diff, query={"from_version_id": first, "to_version_id": small, "sections": "tags"}),
            get("v", diff, query={"from_version_id": first, "to_version_id": small, "include_entries": "no"}),
            get("v", f"{diff}/raw", query={"from_version_id": small, "to_version_id": first}),
            get("v", f"{diff}/export", query={"from_version_id": first, "to_version_id": small}),
            get("v", f"{diff}/export", query={"from_version_id": first, "to_version_id": small, "format": "patch"}),
            get("v", diff, query={"from_version_id": first, "to_version_id": wide}),
            get("v", diff, query={"from_version_id": first, "to_version_id": wide, "sections": "acl_policies"}),
            get("v", diff, query={"from_version_id": wide, "to_version_id": deleted_version, "include_entries": "0"}),
            get("v", diff, query={"from_version_id": first, "to_version_id": foreign}),
            get("v", f"/organizations/{other_org}/diff", query={"from_version_id": foreign, "to_version_id": foreign}),
            get("v", diff, query={"from_version_id": first, "to_version_id": "65a1f00000000000000000ff"}),
            get("v", diff),
            get("v", diff, query={"from_version_id": "nope", "to_version_id": second, "include_entries": "maybe",
                                  "sections": "s" * 1025}),
            get("v", diff, query={**pair, "sections": "s" * 1024}),
            get("v", "/organizations/nope/diff"),
            get("v", "/organizations/nope/diff", query=pair),
            get("v", f"/organizations/{missing_org}/diff", query=pair),
            get("v", f"/organizations/{missing_org}/diff", query={"from_version_id": "x"}),
            get("n", f"{diff}/raw", query=pair),
            get("v", f"{diff}/raw", query=pair),
            get("v", f"{diff}/raw", query={"from_version_id": wide, "to_version_id": deleted_version}),
            get("v", f"{diff}/raw", query={"from_version_id": first, "to_version_id": foreign}),
            get("v", f"{diff}/raw", query={"to_version_id": "x"}),
            get("v", "/organizations/nope/raw", query=pair),
            get("v", "/organizations/nope/diff/raw", query={"from_version_id": first}),
            get("v", f"/organizations/{missing_org}/diff/raw", query=pair),
            get("n", f"{diff}/export", query=pair),
            get("v", f"{diff}/export", query=pair),
            get("v", f"{diff}/export", query={**pair, "format": "json"}),
            get("v", f"{diff}/export", query={**pair, "format": "patch"}),
            get("v", f"{diff}/export", query={"from_version_id": second, "to_version_id": first, "format": "patch"}),
            get("v", f"{diff}/export", query={"from_version_id": first, "to_version_id": wide, "format": "patch"}),
            get("v", f"{diff}/export", query={**pair, "format": "yaml"}),
            get("v", f"{diff}/export", query={**pair, "export_format": "patch"}),
            get("v", f"{diff}/export", query={"from_version_id": first, "to_version_id": foreign, "format": "patch"}),
            get("v", "/organizations/nope/diff/export", query={"format": "csv"}),
            get("v", f"/organizations/{missing_org}/diff/export", query=pair),
        ],
    }

    # AI assistance on a comparison: the summary and follow-up questions, from the redacted evidence only.
    leaked, large, larger = "65a1f00000000000000000f7", "65a1f00000000000000000f8", "65a1f00000000000000000f9"
    big = {f"key_{i:03d}": i for i in range(140)} | {"auth": {"psk": guest["auth"]["psk"]}}
    bigger = {f"key_{i:03d}": i + 1 for i in range(0, 140, 1)} | {"auth": {"psk": changed["auth"]["psk"]}}

    def assist(path: str, body: object, client: str = "v", **extra: object) -> dict:
        return post(client, f"/ai/{path}", csrf=True, json=body, **extra)

    asked = {"organization_id": org, **pair}
    answered = json.dumps({
        "summary": "  Renames the guest SSID and disables it.  ",
        "intent": ["Rename the guest network", "  ", 7, None, {"why": "it's"}],
        "flags": [{"level": "CRIT", "text": "Guest network disabled", "ref": "enabled"},
                  {"level": "danger", "text": " New PSK ", "ref": ""}, {"text": ""}, "loose", {"level": 2, "text": 3},
                  {"text": "Reordered port usages", "ref": 5}]})
    ai_diff = {
        "name": "AI assistance on a comparison: the summary, its reuse, and follow-up questions",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations",
             "documents": [organization(org, "mist-one"), organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "object_versions", "documents": [
                version(first, wlan, 1, "initial", guest, -300),
                version(second, wlan, 2, "updated", changed, -200, actor="admin@example.net"),
                version(foreign, wlan, 1, "initial", guest, -300, organization_id=other_org),
                version(small, wlan, 5, "restored", small_change, -10),
                version(leaked, wlan, 6, "updated", {**guest, "ssid": "copied {'$encrypted': 'v1:abc'}"}, -9),
                version(large, wlan, 7, "updated", big, -8),
                version(larger, wlan, 8, "updated", bigger, -7),
            ]},
            login("a", "admin@example.net"),
            login("v", "viewer@example.net"),
            assist("diff-summary", asked, client="n"),
            assist("diff-followup", {**asked, "question": "Why?"}, client="n"),
            # Signing in comes before the fields.
            assist("diff-summary", {"regenerate": "maybe"}, client="n"),
            # The request is checked before anything is looked up.
            assist("diff-summary", {}),
            assist("diff-summary", {"organization_id": "nope", "from_version_id": 5, "to_version_id": second,
                                    "regenerate": "maybe"}),
            assist("diff-summary", ["organization_id"]),
            post("v", "/ai/diff-summary", csrf=True, body="{", headers={"content-type": "application/json"}),
            assist("diff-followup", asked),
            assist("diff-followup", {**asked, "question": "ok"}),
            assist("diff-followup", {**asked, "question": "q" * 501}),
            assist("diff-followup", {**asked, "question": 42}),
            # Versions of another organization, or none, are not found, whether or not AI is on.
            assist("diff-summary", {**asked, "to_version_id": foreign}),
            assist("diff-summary", {"organization_id": other_org, **pair}),
            # In a JSON body, a null identifier is a fresh one, as `ObjectId(None)` is, so nothing is found.
            assist("diff-summary", {**asked, "organization_id": None}),
            assist("diff-followup", {**asked, "from_version_id": "65a1f00000000000000000ff", "question": "Why?"}),
            # AI is off: the deterministic comparison remains.
            assist("diff-summary", asked),
            assist("diff-followup", {**asked, "question": "Why?"}),
            send("a", "PUT", "/ai/settings", json={"enabled": True, "base_url": "{ai}/v1", "model": "gpt-test",
                                                   "api_key": "sk-test-key-1234", "max_response_tokens": 900}),
            {"op": "provider", "routes": {chat: [completion(answered), completion("Plain prose summary."),
                                                 completion("{\"summary\": \"\", \"intent\": \"x\"}"),
                                                 completion("[\"not an object\"]", model="")]}},
            assist("diff-summary", asked),
            # The same comparison again is the summary already made: no request, no audit.
            assist("diff-summary", asked),
            assist("diff-summary", {**asked, "regenerate": False}),
            assist("diff-summary", {**asked, "regenerate": True}),
            assist("diff-summary", asked),
            # The other direction is another comparison.
            assist("diff-summary", {"organization_id": org, "from_version_id": second, "to_version_id": first}),
            assist("diff-summary", {"organization_id": org, "from_version_id": first, "to_version_id": small}),
            # More changes than one request carries, in sections.
            assist("diff-summary", {"organization_id": org, "from_version_id": large, "to_version_id": larger}),
            # A display value that still names a marker is never sent.
            assist("diff-summary", {"organization_id": org, "from_version_id": first, "to_version_id": leaked}),
            assist("diff-followup", {"organization_id": org, "from_version_id": first, "to_version_id": leaked,
                                     "question": "What changed?"}),
            # Follow-up questions are never reused.
            {"op": "provider", "routes": {chat: [completion("  The SSID was renamed.\n"),
                                                 completion("No idea.", model="gpt-other",
                                                            usage={"prompt_tokens": 40, "completion_tokens": 2}),
                                                 {"status": 500, "json": {}}, {"status": 429, "json": {}}]}},
            assist("diff-followup", {**asked, "question": "What changed?"}),
            assist("diff-followup", {**asked, "question": "Pourquoi « ça » ? \"quoted\" \t $encrypted"}),
            assist("diff-followup", {**asked, "question": "Again?"}),
            # A follow-up carries the same evidence, cut at the same limit.
            assist("diff-followup", {"organization_id": org, "from_version_id": large, "to_version_id": larger,
                                     "question": "Which keys changed?"}),
            assist("diff-summary", {**asked, "regenerate": True}),
            # The provider failed, so the earlier summary is still the one kept.
            assist("diff-summary", asked),
            # Another configured model is another summary.
            send("a", "PUT", "/ai/settings", json={"enabled": True, "base_url": "{ai}/v1", "model": "gpt-next"}),
            {"op": "provider", "routes": {chat: [completion(answered, model="gpt-next-1")]}},
            assist("diff-summary", asked),
            assist("diff-summary", asked, client="a"),
            # A stored key that no longer opens makes AI unavailable, cached summary or not.
            {"op": "update", "collection": "application_configuration", "filter": {"key": "global"},
             "update": {"$set": {"encrypted_impact_ai_api_key": "v1:unreadable"}}},
            assist("diff-summary", asked),
            assist("diff-followup", {**asked, "question": "Why?"}),
            send("a", "PUT", "/ai/settings", json={"enabled": False, "base_url": "{ai}/v1", "model": "gpt-next",
                                                   "clear_api_key": True}),
            assist("diff-summary", asked),
            get("v", "/ai/status"),
        ],
    }

    # The change list: confirmed change groups in a window, filtered and summarized from their monitoring sessions.
    def change_group(oid: str, audit_id: str, minutes: int, organization_id: str = org, **fields: object) -> dict:
        document = {"_id": {"$oid": oid}, "created_at": {"$now": minutes - 1}, "updated_at": {"$now": minutes},
                    "organization_id": {"$oid": organization_id}, "audit_id": audit_id, "actor": None,
                    "method": None, "message": None, "source": "webhook", "occurred_at": {"$now": minutes},
                    "receipt_ids": [], "affected_site_ids": [], "affected_object_ids": [], "changed_objects": [],
                    "affected_devices": [], "monitoring_session_ids": [], "impact_severity": "none",
                    "recovery_state": "not_applicable", "baseline_confidence": "none",
                    "deterministic_assessment": None, "evidence": [], "degraded_metrics": [], "summary": None,
                    "projection_updated_at": None, "projection_revision": 1, "impact_policy_version": 2}
        document.update(fields)
        return document

    def touched(object_type: str, name: str, event: str = "updated", fields: tuple = (), site: object = None,
                scope: str = "org") -> dict:
        return {"logical_object_id": {"$oid": "65a1f00000000000000000d1"}, "object_type": object_type,
                "object_name": name, "scope": scope, "site_mist_id": site, "event": event,
                "before_version_id": None, "after_version_id": None, "before_version": None, "after_version": None,
                "changed_fields": list(fields)}

    def sle(minutes: int, values: dict, counts: dict, scope_id: str = paris, **fields: object) -> dict:
        document = {"captured_at": {"$now": minutes}, "scope": "site", "scope_id": scope_id, "values": values,
                    "sample_counts": counts}
        document.update(fields)
        return document

    def monitoring(oid: str, device_mac: str, device_type: str, site: str = paris, **fields: object) -> dict:
        document = {"_id": {"$oid": oid}, "created_at": {"$now": -120}, "updated_at": {"$now": -60},
                    "organization_id": {"$oid": org}, "site_id": site, "device_mac": device_mac,
                    "device_name": device_mac, "device_type": device_type, "status": "completed", "active": False}
        document.update(fields)
        return document

    zero_alarm, quiet, recovering, recovered_ap = (
        "65a1f00000000000000000c1", "65a1f00000000000000000c2", "65a1f00000000000000000c3",
        "65a1f00000000000000000c4")
    failed = {"key": "f", "event_type": "AP_CONFIG_FAILED", "occurred_at": {"$now": -90},
              "received_at": {"$now": -89}}
    configured = {"key": "c", "event_type": "AP_CONFIGURED", "occurred_at": {"$now": -80},
                  "received_at": {"$now": -79}}
    psk = touched("wlans", "Guest", fields=("auth.psk",))
    changes = f"/organizations/{org}/change-groups"
    change_list = {
        "name": "the change list: windows, filters, pages and summaries corrected on read",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations",
             "documents": [organization(org, "mist-one"), organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "logical_objects", "documents": [
                logical("65a1f00000000000000000d8", "sites", "Paris", -60, current_mist_id=paris),
                logical("65a1f00000000000000000d9", "sites", "", -60, current_mist_id=lyon),
            ]},
            {"op": "insert", "collection": "monitoring_sessions", "documents": [
                # A coverage drop measured, beside a zero roaming value nothing sampled: the zero is set aside.
                monitoring(zero_alarm, "aabbccddee01", "ap",
                           baseline=sle(-100, {"coverage": 98.0, "roaming": 97.5}, {"coverage": 120, "roaming": 40}),
                           observations=[sle(-70, {"coverage": 60.5, "roaming": 0.0}, {"coverage": 90})],
                           impact_severity="critical", peak_impact_severity="critical",
                           degraded_metrics=["coverage", "roaming"],
                           device_comparisons=[{"triggered_at": {"$now": -95}, "due_at": {"$now": -90},
                                                "baseline": {"captured_at": {"$now": -95}, "device": {"x": "y"}}}]),
                monitoring(quiet, "aabbccddee02", "switch", status="monitoring",
                           baseline=sle(-100, {"coverage": 90.0}, {"coverage": 10}),
                           observations=[sle(-70, {"coverage": 89.0}, {"coverage": 10}, trend={"coverage": [1.0]})]),
                # A configuration failure a later success closed.
                monitoring(recovering, "aabbccddee03", "ap", site=lyon, timeline=[failed, configured],
                           incidents=[{"event_type": "AP_CONFIG_FAILED", "occurred_at": {"$now": -89},
                                       "severity": "warning", "resolved": False, "resolved_at": None}],
                           impact_severity="warning", peak_impact_severity="warning"),
                monitoring(recovered_ap, "aabbccddee04", "ap", impact_severity="warning",
                           peak_impact_severity="critical",
                           baseline=sle(-100, {"coverage": 95.0}, {"coverage": 50}),
                           observations=[sle(-70, {"coverage": 94.0}, {"coverage": 50})]),
            ]},
            {"op": "insert", "collection": "audit_change_groups", "documents": [
                change_group("65a1f00000000000000000b1", "audit-0001", -60, actor="Viewer", message="Update WLAN",
                             changed_objects=[psk, touched("site_wlans", "Lobby", site=paris, scope="site")],
                             affected_site_ids=[paris],
                             affected_devices=[{"device_mac": "aa:bb:cc:dd:ee:01", "device_name": "ap-1",
                                                "device_type": "ap", "site_mist_id": paris},
                                               {"device_mac": "aabbccddee02", "device_name": "sw-1",
                                                "device_type": "switch", "site_mist_id": paris}],
                             monitoring_session_ids=[{"$oid": zero_alarm}, {"$oid": quiet},
                                                     {"$oid": "65a1f00000000000000000cf"}],
                             impact_severity="critical", recovery_state="unrecovered", baseline_confidence="low",
                             degraded_metrics=["coverage", "roaming"], summary="Coverage collapsed at Paris",
                             evidence=[{"label": "stored", "severity": "critical"}]),
                change_group("65a1f00000000000000000b2", "audit-0002", -50, actor="admin@example.net",
                             changed_objects=[touched("rftemplates", "Campus RF", fields=("band_5.power",))],
                             affected_site_ids=[lyon, "site-unknown"],
                             affected_devices=[{"device_mac": "aabbccddee03", "device_type": "ap",
                                                "site_mist_id": lyon}],
                             monitoring_session_ids=[{"$oid": recovering}], impact_severity="warning",
                             recovery_state="unrecovered", summary="A failure is waiting"),
                change_group("65a1f00000000000000000b3", "audit-0003", -40, actor="admin",
                             changed_objects=[touched("assets", "Badge", event="created")],
                             impact_severity="critical", summary="Should be excluded"),
                change_group("65a1f00000000000000000b4", "audit-0004", -30, actor="admin2",
                             changed_objects=[touched("devices", "AP-12", fields=("name", "notes"), site=paris)],
                             impact_severity="warning", summary="Only a rename"),
                change_group("65a1f00000000000000000b5", "audit-0005", -20, actor=None,
                             changed_objects=[touched("networktemplates", "Branch", event="deleted"),
                                              touched("wlans", "Corp")],
                             impact_severity="info", summary="Roaming recovered (a.b"),
                change_group("65a1f00000000000000000b6", "audit-0006", -10, actor="sysadmin",
                             summary="No captured difference"),
                change_group("65a1f00000000000000000b7", "audit-0007", -2000, actor="Viewer",
                             changed_objects=[touched("sites", "Paris", fields=("timezone",))],
                             affected_site_ids=[paris], impact_severity="warning", recovery_state="recovered",
                             monitoring_session_ids=[{"$oid": recovered_ap}], summary="Last week"),
                change_group("65a1f00000000000000000b8", "audit-0008", -20000, actor="Viewer",
                             changed_objects=[psk], impact_severity="none", recovery_state="completed",
                             summary="Last month"),
                change_group("65a1f00000000000000000b9", "audit-0009", -5, organization_id=other_org,
                             changed_objects=[psk], impact_severity="critical", summary="Another organization"),
                change_group("65a1f00000000000000000ba", "audit-0010", 30, actor="Viewer",
                             changed_objects=[psk], summary="In the future"),
                change_group("65a1f00000000000000000bb", "audit-0011", -9000, actor="Viewer",
                             changed_objects=[psk], impact_severity="warning", summary="Six days ago"),
            ]},
            login("v", "viewer@example.net"),
            get("n", changes),
            get("v", changes),
            get("v", changes, query={"range": "7d"}),
            get("v", changes, query={"range": "30d", "limit": "3"}),
            get("v", changes, query={"range": "30d", "skip": "2", "limit": "2"}),
            get("v", changes, query={"range": "30d", "skip": "50"}),
            get("v", changes, query={"severity": "critical"}),
            get("v", changes, query={"severity": "warning", "range": "7d"}),
            get("v", changes, query={"severity": "none", "range": "30d"}),
            get("v", changes, query={"severity": "any"}),
            get("v", changes, query={"actor": "VIEWER", "range": "30d"}),
            get("v", changes, query={"actor": "admin"}),
            get("v", changes, query={"actor": ""}),
            get("v", changes, query={"q": "guest"}),
            get("v", changes, query={"q": "AUDIT-0002"}),
            get("v", changes, query={"q": "roaming recovered (a."}),
            get("v", changes, query={"q": "collapsed"}),
            get("v", changes, query={"q": ""}),
            get("v", changes, query={"q": "lobby", "actor": "viewer", "severity": "critical"}),
            get("v", changes, query={"as_of": {"$now": -1500}, "range": "24h"}),
            get("v", changes, query={"as_of": {"$now": -45}, "range": "30d"}),
            get("v", changes, query={"as_of": {"$now": -45}, "q": "collapsed"}),
            get("v", changes, query={"as_of": {"$now": -45}, "q": "lobby"}),
            get("v", changes, query={"as_of": {"$now": -45}, "severity": "critical"}),
            get("v", changes, query={"as_of": {"$now": -45}, "severity": "any"}),
            get("v", changes, query={"as_of": {"$now": 60}}),
            get("v", changes, query={"as_of": "nope"}),
            get("v", changes, query={"as_of": "2026-13-01", "severity": "critical"}),
            get("v", changes, query={"range": "1y", "severity": "bad", "skip": "-1", "limit": "0"}),
            get("v", changes, query={"limit": "501"}),
            get("v", changes, query={"limit": "500", "skip": "x"}),
            get("v", "/organizations/nope/change-groups", query={"range": "1y"}),
            get("v", "/organizations/nope/change-groups"),
            get("v", f"/organizations/{missing_org}/change-groups", query={"range": "1y"}),
            get("v", f"/organizations/{other_org}/change-groups"),
        ],
    }

    # One change's detail: objects, devices read as monitoring left them, competing changes, and a past instant.
    ap_live, sw_stalled, ap_recovering, ap_later = (
        "65a1f00000000000000000e1", "65a1f00000000000000000e2", "65a1f00000000000000000e3",
        "65a1f00000000000000000e4")
    reverted = {"key": "r", "event_type": "AP_CONFIG_REVERTED", "occurred_at": {"$now": -75},
                "received_at": {"$now": -74}}
    lobby = touched("site_wlans", "Lobby", site=paris, scope="site")
    detail_group, competitor, excluded_group = (
        "65a1f00000000000000000f1", "65a1f00000000000000000f2", "65a1f00000000000000000f3")
    one = f"{changes}/{detail_group}"
    change_detail = {
        "name": "one change's detail: evidence, devices, competing changes and past instants",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations",
             "documents": [organization(org, "mist-one"), organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "logical_objects", "documents": [
                logical("65a1f00000000000000000d8", "sites", "Paris", -60, current_mist_id=paris),
                logical("65a1f00000000000000000d9", "sites", "", -60, current_mist_id=lyon),
            ]},
            {"op": "insert", "collection": "monitoring_sessions", "documents": [
                # Configured before monitoring started, completed early, with device state captured twice.
                monitoring(ap_live, "aabbccddee11", "ap", created_at={"$now": -125},
                           audit_ids=["audit-0101", "audit-0199"], change_triggered_at={"$now": -110},
                           config_applied_at={"$now": -115}, monitoring_started_at={"$now": -100},
                           monitoring_ends_at={"$now": 20}, completed_at={"$now": -40},
                           baseline=sle(-105, {"coverage": 96.0, "roaming": 95.0}, {"coverage": 80, "roaming": 30}),
                           observations=[sle(-70, {"coverage": 84.0, "roaming": 95.5}, {"coverage": 80, "roaming": 30}),
                                         sle(-50, {"coverage": 82.5, "roaming": 94.0}, {"coverage": 70, "roaming": 30})],
                           impact_severity="warning", peak_impact_severity="warning", degraded_metrics=["coverage"],
                           deterministic_summary="Coverage fell at Paris",
                           device_comparisons=[
                               {"triggered_at": {"$now": -104}, "due_at": {"$now": -90},
                                "baseline": {"captured_at": {"$now": -102}, "clients": [{"mac": "x"}]},
                                "followup": {"captured_at": {"$now": -88}}},
                               {"triggered_at": {"$now": -104}, "due_at": {"$now": -90},
                                "baseline": {"captured_at": {"$now": -104}, "radios": [{"band": "5"}]}}]),
                # Monitoring past its end with nothing observed: stalled, its progress capped.
                monitoring(sw_stalled, "AA:BB:CC:DD:EE:12", "switch", status="monitoring", device_name="",
                           config_applied_at={"$now": -55}, monitoring_started_at={"$now": -50},
                           monitoring_ends_at={"$now": -10}, updated_at={"$now": -12},
                           baseline=sle(-52, {"coverage": 90.0}, {"coverage": 10})),
                # Failed, then configured, then rolled back: the failure is closed and the revert is shown.
                monitoring(ap_recovering, "aabbccddee13", "ap", site=lyon, status="failed", created_at={"$now": -100},
                           timeline=[failed, configured, reverted],
                           incidents=[{"event_type": "AP_CONFIG_FAILED", "occurred_at": {"$now": -89},
                                       "severity": "warning", "resolved": False, "resolved_at": None}],
                           impact_severity="warning", peak_impact_severity="warning"),
                # Monitoring that has not reached its start yet, at a site only the session names.
                monitoring(ap_later, "aabbccddee14", "ap", site="site-nice", status="awaiting_config",
                           monitoring_started_at={"$now": 30}, change_triggered_at={"$now": 20}),
            ]},
            {"op": "insert", "collection": "audit_change_groups", "documents": [
                change_group(detail_group, "audit-0101", -120, actor="Viewer", message="Update WLAN \"Guest\"",
                             method="PUT", changed_objects=[psk, lobby], affected_site_ids=[paris, lyon],
                             affected_devices=[
                                 {"device_mac": "aa:bb:cc:dd:ee:11", "device_name": "ap-1", "device_type": "ap",
                                  "site_mist_id": paris},
                                 {"device_mac": "aabbccddee12", "device_name": "sw-1", "device_type": "switch",
                                  "site_mist_id": paris},
                                 {"device_mac": "aabbccddee99", "device_name": "ap-9", "device_type": "ap",
                                  "site_mist_id": paris},
                                 {"device_mac": "aabbccddee13", "device_type": "ap", "site_mist_id": lyon},
                                 {"device_mac": "aabbccddee77", "device_type": "gateway", "site_mist_id": nowhere}],
                             monitoring_session_ids=[{"$oid": sw_stalled}, {"$oid": ap_live}, {"$oid": ap_recovering},
                                                     {"$oid": ap_later}, {"$oid": "65a1f00000000000000000ef"}],
                             impact_severity="warning", recovery_state="unrecovered", baseline_confidence="medium",
                             deterministic_assessment="Coverage fell after the change",
                             degraded_metrics=["coverage"], summary="Coverage fell at Paris",
                             evidence=[{"label": "Coverage fell 12 points", "severity": "warning"},
                                       {"label": "One failure", "severity": "info"}]),
                change_group(competitor, "audit-0102", -80, actor="admin", changed_objects=[lobby],
                             affected_site_ids=[paris], summary="Another WLAN change"),
                change_group("65a1f00000000000000000f5", "audit-0103", -110, changed_objects=[lobby],
                             affected_site_ids=[paris, lyon], summary="Just before"),
                change_group("65a1f00000000000000000f6", "audit-0104", -60, changed_objects=[psk],
                             affected_site_ids=[lyon], summary="At Lyon, learned from monitoring"),
                change_group("65a1f00000000000000000fc", "audit-0111", -105, changed_objects=[psk],
                             affected_site_ids=[lyon], summary="At Lyon, before the past instant"),
                change_group(excluded_group, "audit-0105", -70, message="Add Asset \"Badge\"",
                             changed_objects=[touched("assets", "Badge", event="created", site=paris, scope="site")],
                             affected_site_ids=[paris], affected_devices=[{"device_mac": "aabbccddee11"}],
                             monitoring_session_ids=[{"$oid": ap_live}], impact_severity="critical",
                             deterministic_assessment="stored", evidence=[{"label": "stored"}]),
                change_group("65a1f00000000000000000f7", "audit-0106", -300, changed_objects=[lobby],
                             affected_site_ids=[paris], summary="Long before"),
                change_group("65a1f00000000000000000f8", "audit-0107", -5, changed_objects=[lobby],
                             affected_site_ids=[paris], summary="After monitoring ended"),
                change_group("65a1f00000000000000000f9", "audit-0108", -100, affected_site_ids=[paris],
                             summary="A receipt only"),
                change_group("65a1f00000000000000000fa", "audit-0109", -100, organization_id=other_org,
                             changed_objects=[lobby], affected_site_ids=[paris], summary="Another organization"),
                change_group("65a1f00000000000000000fb", "audit-0110", -30, changed_objects=[psk],
                             summary="Nowhere in particular"),
            ]},
            login("v", "viewer@example.net"),
            get("n", one),
            get("v", one),
            get("v", one, query={"as_of": {"$now": -100}}),
            get("v", one, query={"as_of": {"$now": -119}}),
            get("v", one, query={"as_of": {"$now": -130}}),
            get("v", one, query={"as_of": "nope"}),
            get("v", f"{changes}/{competitor}"),
            get("v", f"{changes}/{excluded_group}"),
            get("v", f"{changes}/{excluded_group}", query={"as_of": {"$now": -60}}),
            get("v", f"{changes}/65a1f00000000000000000f9"),
            get("v", f"{changes}/65a1f00000000000000000fb"),
            get("v", f"{changes}/65a1f00000000000000000fa"),
            get("v", f"/organizations/{other_org}/change-groups/65a1f00000000000000000fa"),
            get("v", f"{changes}/65a1f00000000000000000ff"),
            get("v", f"{changes}/x"),
            get("v", f"{changes}/x", query={"as_of": "2026-13-01"}),
            get("v", "/organizations/nope/change-groups/x", query={"as_of": "bad"}),
            get("v", f"/organizations/nope/change-groups/{detail_group}"),
            get("v", f"/organizations/{missing_org}/change-groups/x", query={"as_of": "bad"}),
            get("v", f"/organizations/{missing_org}/change-groups/{detail_group}"),
        ],
    }

    # Global search: objects, changes, actors, sites and restores, each capped, shared fairly on one page.
    def restore(oid: str, minutes: int, mode: str, status: str, organization_id: str = org) -> dict:
        return {"_id": {"$oid": oid}, "created_at": {"$now": minutes}, "updated_at": {"$now": minutes},
                "organization_id": {"$oid": organization_id}, "requested_by": {"$oid": "65a1f00000000000000000ee"},
                "mode": mode, "include_dependencies": True, "requested_version_ids": [],
                "baseline_snapshot_id": None, "superseded_by": None, "target_at": {"$now": minutes - 60},
                "status": status, "actions": [], "warnings": [], "preflight_errors": []}

    searching = f"/organizations/{org}/search"
    wlan_objects = [logical(f"65a1f0000000000000000{n:03x}", "wlans", f"Corp WLAN {n:02d}", -n) for n in range(12)]
    search = {
        "name": "global search: kinds, caps, a fair page and literal terms",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations",
             "documents": [organization(org, "mist-one"), organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "logical_objects", "documents": [
                *wlan_objects,
                logical("65a1f00000000000000001a1", "sites", "Paris", -60, current_mist_id="site-paris"),
                logical("65a1f00000000000000001a2", "sites", "", -60, current_mist_id="site-wlan-depot"),
                logical("65a1f00000000000000001a3", "rftemplates", "a.b(c) [rf]", -60, is_deleted=True,
                        current_version=4),
                logical("65a1f00000000000000001a4", "site_wlans", "Lobby", -60, site="site-paris",
                        current_version=2),
                logical("65a1f00000000000000001a5", "networktemplates", "", -60),
                logical("65a1f00000000000000001a6", "wlans", "Corp WLAN other org", -60, organization_id=other_org),
                *[logical(f"65a1f00000000000000001b{n}", "sites", f"WLAN lab {n}", -60, current_mist_id=f"lab-{n}")
                  for n in range(3)],
            ]},
            {"op": "insert", "collection": "audit_change_groups", "documents": [
                change_group("65a1f00000000000000002b1", "audit-wlan-01", -30, actor="wlan-admin@example.net",
                             changed_objects=[touched("wlans", "Corp WLAN 01", fields=("auth.psk",))],
                             impact_severity="warning"),
                change_group("65a1f00000000000000002b2", "audit-0002", -20, actor="wlan-admin@example.net",
                             message="Update WLAN", changed_objects=[touched("wlans", "Guest")]),
                change_group("65a1f00000000000000002b3", "audit-0003", -10, actor="Ops",
                             changed_objects=[touched("site_wlans", "Lobby WLAN", site="site-paris", scope="site")],
                             impact_severity="critical"),
                change_group("65a1f00000000000000002b4", "audit-wlan-04", -5, actor=None,
                             changed_objects=[touched("wlans", "Corp")]),
                change_group("65a1f00000000000000002b5", "audit-wlan-05", -4, actor="someone",
                             summary="no captured difference"),
                change_group("65a1f00000000000000002b6", "audit-0006", -3, actor="WLAN-ADMIN@example.net",
                             changed_objects=[touched("wlans", "a.b(c) [rf]")]),
                change_group("65a1f00000000000000002b7", "audit-wlan-07", -2, organization_id=other_org,
                             changed_objects=[touched("wlans", "Corp")]),
                change_group("65a1f00000000000000002b8", "audit-0008", -1, actor="",
                             changed_objects=[touched("wlans", "Corp WLAN 03")]),
                *[change_group(f"65a1f00000000000000002c{n}", f"audit-wlan-1{n}", -40 - n, actor="Ops",
                               changed_objects=[touched("wlans", "Corp")]) for n in range(4)],
            ]},
            {"op": "insert", "collection": "restore_operations", "documents": [
                restore("65a1f00000000000000003c1", -50, "exact", "completed"),
                restore("65a1f00000000000000003c2", -40, "non_destructive", "failed"),
                restore("65a1f000000000000000a3c3", -30, "exact", "planned", organization_id=other_org),
            ]},
            login("v", "viewer@example.net"),
            get("n", searching, query={"q": "wlan"}),
            get("v", searching, query={"q": "wlan"}),
            get("v", searching, query={"q": "WLAN", "limit": "5"}),
            get("v", searching, query={"q": "wlan", "limit": "1"}),
            get("v", searching, query={"q": "wlan", "limit": "100"}),
            get("v", searching, query={"q": "a.b(c) [rf]"}),
            get("v", searching, query={"q": "a.b"}),
            get("v", searching, query={"q": ".*"}),
            get("v", searching, query={"q": "  paris  "}),
            get("v", searching, query={"q": " p "}),
            get("v", searching, query={"q": "audit-0"}),
            get("v", searching, query={"q": "AUDIT-0"}),
            get("v", searching, query={"q": "lab-"}),
            get("v", searching, query={"q": "wlan-admin"}),
            get("v", searching, query={"q": "3c"}),
            get("v", searching, query={"q": "a3c3"}),
            get("v", searching, query={"q": "lobby"}),
            get("v", searching, query={"q": "nothing matches"}),
            get("v", searching, query={"q": "p"}),
            get("v", searching, query={"q": ""}),
            get("v", searching),
            get("v", searching, query={"q": "wlan", "limit": "0"}),
            get("v", searching, query={"q": "wlan", "limit": "101"}),
            get("v", searching, query={"q": "x", "limit": "y"}),
            get("v", f"/organizations/{other_org}/search", query={"q": "corp"}),
            get("v", "/organizations/nope/search", query={"q": "x"}),
            get("v", "/organizations/nope/search"),
            get("v", f"/organizations/{missing_org}/search"),
        ],
    }

    # Point in time: the time bar's markers, the mode a request browses in, a reconstructed state and one object.
    pit = f"/organizations/{org}/point-in-time"
    kept, removed, site_wlan, late = ("65a1f00000000000000004a1", "65a1f00000000000000004a2",
                                      "65a1f00000000000000004a3", "65a1f00000000000000004a4")
    foreign = "65a1f00000000000000004a5"
    as_of = "x-config-guardian-as-of"
    point_in_time = {
        "name": "point in time: markers, mode, reconstructed state and one object at an instant",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations",
             "documents": [organization(org, "mist-one"), organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "logical_objects", "documents": [
                logical(kept, "wlans", "Guest", -10, current_version=3),
                logical(removed, "wlans", "Corp", -100, is_deleted=True, current_version=2),
                logical(site_wlan, "site_wlans", "Lobby", -150, site="site-paris"),
                logical(late, "rftemplates", "Campus", -50),
                logical(foreign, "wlans", "Elsewhere", -300, organization_id=other_org),
            ]},
            {"op": "insert", "collection": "object_versions", "documents": [
                version("65a1f00000000000000004b1", kept, 1, "initial", {"ssid": "Guest", "psk": "one"}, -300),
                version("65a1f00000000000000004b2", kept, 2, "updated", {"ssid": "Guest", "psk": "two"}, -150),
                version("65a1f00000000000000004b3", kept, 3, "updated", {"ssid": "Guest 3"}, -10),
                version("65a1f00000000000000004b4", removed, 1, "initial", {"ssid": "Corp"}, -300),
                version("65a1f00000000000000004b5", removed, 2, "deleted", {"ssid": "Corp"}, -100, is_deleted=True),
                version("65a1f00000000000000004b6", site_wlan, 1, "initial", {"ssid": "Lobby"}, -250),
                version("65a1f00000000000000004b7", late, 1, "created", {"name": "Campus"}, -50),
                version("65a1f00000000000000004b8", foreign, 1, "initial", {"ssid": "Elsewhere"}, -300,
                        organization_id=other_org),
                # Filed under this organization although its object is another's: never this organization's.
                version("65a1f00000000000000004b9", foreign, 2, "updated", {"ssid": "Astray"}, -300),
            ]},
            {"op": "insert", "collection": "audit_change_groups", "documents": [
                change_group("65a1f00000000000000004c1", "audit-pit-1", -10, message="Update WLAN \"Guest\"",
                             changed_objects=[touched("wlans", "Guest")], impact_severity="warning"),
                change_group("65a1f00000000000000004c2", "audit-pit-2", -50, actor="admin",
                             changed_objects=[touched("rftemplates", "Campus", event="created")],
                             impact_severity="critical"),
                change_group("65a1f00000000000000004c3", "audit-pit-3", -2000,
                             changed_objects=[touched("wlans", "Corp", event="deleted")]),
                change_group("65a1f00000000000000004c4", "audit-pit-4", -20, summary="no captured difference"),
                change_group("65a1f00000000000000004c5", "audit-pit-5", -30, organization_id=other_org,
                             changed_objects=[touched("wlans", "Elsewhere")]),
                change_group("65a1f00000000000000004c6", "audit-pit-6", -100, occurred_at=None,
                             created_at={"$now": -100}, changed_objects=[touched("wlans", "Corp", event="deleted")]),
                # Inside thirty days, outside seven.
                change_group("65a1f00000000000000004c7", "audit-pit-7", -42000,
                             changed_objects=[touched("wlans", "Guest")]),
            ]},
            login("v", "viewer@example.net"),
            get("n", f"{pit}/markers"),
            get("v", f"{pit}/markers"),
            get("v", f"{pit}/markers", query={"range": "7d"}),
            get("v", f"{pit}/markers", query={"range": "30d"}),
            get("v", f"{pit}/markers", query={"range": "1y"}),
            get("v", f"{pit}/markers", headers={as_of: {"$now": -30}}),
            get("v", f"{pit}/markers", query={"range": "7d"}, headers={as_of: {"$now": -30, "offset": 120}}),
            get("v", f"{pit}/markers", headers={as_of: {"$now": -40, "offset": None}}),
            get("v", f"{pit}/markers", headers={as_of: {"$now": -40, "offset": -330}}),
            get("v", f"{pit}/markers", headers={as_of: "nope"}),
            get("v", f"{pit}/markers", query={"range": "1y"}, headers={as_of: ""}),
            get("n", f"{pit}/mode"),
            get("v", f"{pit}/mode"),
            get("v", f"{pit}/mode", headers={as_of: {"$now": -60}}),
            get("v", f"{pit}/mode", headers={as_of: {"$now": -60, "offset": 60}}),
            get("v", f"{pit}/mode", headers={as_of: {"$now": -60, "offset": None}}),
            get("v", f"{pit}/mode", headers={as_of: "2026-13-01"}),
            get("v", "/organizations/nope/point-in-time/mode", headers={as_of: "x"}),
            get("v", f"/organizations/{missing_org}/point-in-time/mode", headers={as_of: "x"}),
            get("n", f"{pit}/state", query={"at": {"$now": -200}}),
            get("v", f"{pit}/state", query={"at": {"$now": -200}}),
            get("v", f"{pit}/state", query={"at": {"$now": -60}}),
            get("v", f"{pit}/state", query={"at": {"$now": -60, "offset": 120}}),
            get("v", f"{pit}/state", query={"at": {"$now": -400}}),
            get("v", f"{pit}/state", query={"at": {"$now": 0}, "scope": "site", "site_id": "site-paris"}),
            get("v", f"{pit}/state", query={"at": {"$now": 0}, "scope": "org", "site_id": "site-paris"}),
            get("v", f"{pit}/state", query={"at": {"$now": 0}, "scope": "site"}),
            get("v", f"{pit}/state", query={"at": {"$now": 0}, "scope": "site", "site_id": ""}),
            get("v", f"{pit}/state"),
            get("v", f"{pit}/state", query={"at": "nope", "scope": "region"}),
            get("v", "/organizations/nope/point-in-time/state", query={"scope": "region"}),
            get("n", f"{pit}/objects/{kept}"),
            get("v", f"{pit}/objects/{kept}"),
            get("v", f"{pit}/objects/{kept}", query={"at": {"$now": -200}}),
            get("v", f"{pit}/objects/{kept}", headers={as_of: {"$now": -200}}),
            get("v", f"{pit}/objects/{kept}", query={"at": {"$now": -20}}, headers={as_of: {"$now": -200}}),
            get("v", f"{pit}/objects/{kept}", query={"at": {"$now": -400}}),
            get("v", f"{pit}/objects/{removed}"),
            get("v", f"{pit}/objects/{removed}", query={"at": {"$now": -200}}),
            get("v", f"{pit}/objects/{foreign}", query={"at": {"$now": -200}}),
            get("v", f"{pit}/objects/65a1f00000000000000004af"),
            get("v", f"{pit}/objects/x", query={"at": "bad"}, headers={as_of: "bad"}),
            get("v", f"/organizations/nope/point-in-time/objects/x", query={"at": "bad"}, headers={as_of: "bad"}),
            get("v", f"/organizations/{missing_org}/point-in-time/objects/x", query={"at": "bad"}),
            get("v", f"/organizations/{other_org}/point-in-time/objects/{foreign}"),
        ],
    }

    # The Overview: badge counts from one facet, the feed through the change summaries, and the sections that
    # only have a present (safety net, pending approvals, failed restores).
    def manifest(oid: str, minutes: int, kind: str, status: str, organization_id: str = org, **fields: object) -> dict:
        document = {"_id": {"$oid": oid}, "created_at": {"$now": minutes}, "updated_at": {"$now": minutes + 5},
                    "organization_id": {"$oid": organization_id}, "kind": kind, "status": status, "active": False,
                    "started_at": {"$now": minutes + 1}, "completed_at": {"$now": minutes + 5},
                    "discovered_objects": 42, "created_versions": 3, "unchanged_objects": 39, "deleted_objects": 0,
                    "errors": []}
        document.update(fields)
        return document

    def approval(oid: str, minutes: int, operation: str, status: str = "pending", organization_id: str = org,
                 **fields: object) -> dict:
        document = {"_id": {"$oid": oid}, "created_at": {"$now": minutes}, "updated_at": {"$now": minutes},
                    "organization_id": {"$oid": organization_id}, "restore_operation_id": {"$oid": operation},
                    "requested_by": {"$oid": OPERATOR}, "requested_by_email": "operator@example.net",
                    "plan_hash": "sha256:plan", "intent_hash": None, "action_signature": None,
                    "triggered_rules": [], "status": status, "decided_by": None, "decided_by_email": None,
                    "decided_at": None, "decision_reason": None, "expires_at": {"$now": minutes + 1440},
                    "summary": "", "object_count": 0, "delete_count": 0}
        document.update(fields)
        return document

    def action(order: int) -> dict:
        return {"logical_object_id": {"$oid": "65a1f00000000000000000d1"},
                "source_version_id": {"$oid": "65a1f00000000000000000d2"}, "baseline_version_id": None,
                "order": order, "action": "update", "scope": "org", "object_type": "wlans", "object_name": "Guest",
                "current_mist_id": "wlan-1", "site_mist_id": None, "protected_configuration": {},
                "expected_current_hash": None, "depends_on": [], "reference_remap": {}, "reason": "restore",
                "status": "failed" if order == 1 else "completed", "resulting_mist_id": None, "error": None,
                "outcome_unknown": False}

    view = f"/organizations/{org}/overview"
    webhook_secret = "v1:a-sealed-webhook-secret"
    overview = {
        "name": "the overview: counts, the feed and the safety net, now and at a past instant",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations", "documents": [
                {**organization(org, "mist-one"), "encrypted_webhook_secret": webhook_secret,
                 "webhook_last_received_at": {"$now": -5}, "credential_verified_at": {"$now": -2880},
                 "credential_error": None, "initial_snapshot_completed_at": {"$now": -890},
                 "reconciliation_cron": "0 */6 * * *"},
                organization(other_org, "mist-two"),
            ]},
            {"op": "insert", "collection": "monitoring_sessions", "documents": [
                monitoring("65a1f00000000000000005e1", "aabbccddee51", "ap",
                           baseline=sle(-100, {"coverage": 98.0}, {"coverage": 120}),
                           observations=[sle(-70, {"coverage": 60.5}, {"coverage": 90})],
                           impact_severity="critical", peak_impact_severity="critical",
                           degraded_metrics=["coverage"]),
            ]},
            {"op": "insert", "collection": "audit_change_groups", "documents": [
                change_group("65a1f00000000000000005c1", "audit-ov-1", -10, actor="viewer",
                             changed_objects=[touched("wlans", "Guest")], impact_severity="critical",
                             recovery_state="unrecovered", monitoring_session_ids=[{"$oid": "65a1f00000000000000005e1"}],
                             affected_site_ids=[paris]),
                change_group("65a1f00000000000000005c2", "audit-ov-2", -20, actor="VIEWER@example.net",
                             changed_objects=[touched("wlans", "Corp")], impact_severity="warning"),
                change_group("65a1f00000000000000005c3", "audit-ov-3", -30, actor="viewer2",
                             changed_objects=[touched("zones", "Lobby")], impact_severity="critical",
                             recovery_state="unrecovered"),
                change_group("65a1f00000000000000005c4", "audit-ov-4", -40, actor="admin",
                             changed_objects=[touched("sites", "Paris", fields=("notes",))],
                             impact_severity="warning", recovery_state="unrecovered"),
                change_group("65a1f00000000000000005c5", "audit-ov-5", -50, summary="no captured difference",
                             actor="viewer"),
                change_group("65a1f00000000000000005c6", "audit-ov-6", -3000, actor="viewer",
                             changed_objects=[touched("rftemplates", "Campus", event="created")],
                             impact_severity="critical"),
                change_group("65a1f00000000000000005c7", "audit-ov-7", -42000, actor="admin@example.net",
                             changed_objects=[touched("wlans", "Old")]),
                change_group("65a1f00000000000000005c9", "audit-ov-9", -35, recovery_state="unrecovered",
                             changed_objects=[touched("wlans", "Lobby")]),
                change_group("65a1f00000000000000005c8", "audit-ov-8", -15, organization_id=other_org,
                             changed_objects=[touched("wlans", "Elsewhere")], impact_severity="critical"),
            ]},
            {"op": "insert", "collection": "restore_operations", "documents": [
                {**restore("65a1f00000000000000005a1", -60, "exact", "failed"),
                 "actions": [action(0), action(1), action(2)], "failure_action_order": 1,
                 "completed_at": {"$now": -55}},
                {**restore("65a1f00000000000000005a2", -70, "non_destructive", "compensation_available"),
                 "updated_at": {"$now": -50}},
                {**restore("65a1f00000000000000005a3", -80, "exact", "failed"), "actions": [action(0)]},
                restore("65a1f00000000000000005a4", -90, "exact", "completed"),
                restore("65a1f00000000000000005a5", -95, "exact", "failed", organization_id=other_org),
            ]},
            {"op": "insert", "collection": "restore_approvals", "documents": [
                approval("65a1f00000000000000005b1", -45, "65a1f00000000000000005a1", object_count=1),
                approval("65a1f00000000000000005b2", -65, "65a1f00000000000000005a2", summary="Restore Guest WLAN",
                         object_count=4, delete_count=2),
                approval("65a1f00000000000000005b3", -25, "65a1f00000000000000005a3", delete_count=1),
                approval("65a1f00000000000000005b4", -35, "65a1f00000000000000005a4", status="approved"),
                approval("65a1f00000000000000005b5", -35, "65a1f00000000000000005a5", organization_id=other_org),
            ]},
            {"op": "insert", "collection": "snapshot_manifests", "documents": [
                manifest("65a1f00000000000000005d1", -300, "reconciliation", "completed"),
                manifest("65a1f00000000000000005d2", -130, "manual", "completed", discovered_objects=44),
                manifest("65a1f00000000000000005d3", -20, "manual", "running", completed_at=None),
                manifest("65a1f00000000000000005d4", -400, "initial", "completed", organization_id=other_org),
            ]},
            login("v", "viewer@example.net"),
            login("a", "admin@example.net"),
            get("n", view),
            get("v", view),
            get("a", view),
            get("v", view, query={"counts_only": "true"}),
            get("v", view, query={"range": "7d"}),
            get("v", view, query={"range": "30d", "counts_only": "yes"}),
            get("v", view, query={"as_of": {"$now": -12, "offset": 120}}),
            get("v", view, query={"as_of": {"$now": -12}, "range": "7d", "counts_only": "1"}),
            get("v", view, query={"range": "1y", "counts_only": "maybe", "as_of": "nope"}),
            get("v", "/organizations/nope/overview", query={"range": "1y"}),
            get("v", f"/organizations/{missing_org}/overview", query={"range": "1y"}),
            get("v", f"/organizations/{other_org}/overview"),
            # A backup that gave up part way, a webhook gap and a credential Mist refused.
            {"op": "insert", "collection": "snapshot_manifests", "documents": [
                manifest("65a1f00000000000000005d5", -15, "manual", "partial",
                         errors=[{"object_type": "wlans", "scope_id": None, "message": "timeout", "retryable": True},
                                 {"object_type": "maps", "scope_id": "site-1", "message": "denied",
                                  "retryable": False}]),
            ]},
            {"op": "update", "collection": "organizations", "filter": {"_id": {"$oid": org}}, "update": {"$set": {
                "webhook_last_received_at": {"$now": -95}, "credential_error": "401 Unauthorized"}}},
            get("v", view),
            # The newest attempts failed, the reconciliation among them.
            {"op": "insert", "collection": "snapshot_manifests", "documents": [
                manifest("65a1f00000000000000005d6", -12, "reconciliation", "failed"),
            ]},
            {"op": "update", "collection": "organizations", "filter": {"_id": {"$oid": org}}, "update": {"$set": {
                "webhook_last_received_at": None, "credential_error": ""}}},
            get("v", view),
            {"op": "update", "collection": "snapshot_manifests", "filter": {"_id": {"$oid": "65a1f00000000000000005d6"}},
             "update": {"$set": {"status": "partial"}}},
            {"op": "update", "collection": "organizations", "filter": {"_id": {"$oid": org}}, "update": {"$set": {
                "encrypted_webhook_secret": "", "reconciliation_cron": "*/15 * * * *",
                "credential_verified_at": None}}},
            get("v", view),
            # Only old completed runs: the backup is days behind, the reconciliation overdue, then never completed.
            {"op": "update", "collection": "snapshot_manifests", "filter": {"status": {"$in": ["partial", "failed"]}},
             "update": {"$set": {"status": "running"}}},
            {"op": "update", "collection": "organizations", "filter": {"_id": {"$oid": org}}, "update": {"$set": {
                "reconciliation_cron": "0 2,14 * * *"}}},
            get("v", view),
            {"op": "update", "collection": "snapshot_manifests", "filter": {"kind": "reconciliation"},
             "update": {"$set": {"status": "running"}}},
            get("v", view),
            {"op": "update", "collection": "organizations", "filter": {"_id": {"$oid": org}}, "update": {"$set": {
                "reconciliation_cron": "0 2 1 * *"}}},
            get("v", view),
            {"op": "update", "collection": "organizations", "filter": {"_id": {"$oid": org}}, "update": {
                "$set": {"reconciliation_cron": "not a cron"}, "$unset": {"initial_snapshot_completed_at": ""}}},
            get("v", view),
            # A fifteen-minute schedule nothing kept, then one a stale run kept, then backups days behind.
            {"op": "update", "collection": "organizations", "filter": {"_id": {"$oid": org}}, "update": {"$set": {
                "reconciliation_cron": "*/15 * * * *", "credential_verified_at": {"$now": -2880}}}},
            get("v", view),
            # The clock runs from the first snapshot, not from onboarding.
            {"op": "update", "collection": "organizations", "filter": {"_id": {"$oid": org}}, "update": {"$set": {
                "reconciliation_cron": "0 */6 * * *", "initial_snapshot_completed_at": {"$now": -100}}}},
            get("v", view),
            {"op": "update", "collection": "organizations", "filter": {"_id": {"$oid": org}}, "update": {"$set": {
                "reconciliation_cron": "*/15 * * * *"}}},
            {"op": "update", "collection": "snapshot_manifests", "filter": {"_id": {"$oid": "65a1f00000000000000005d1"}},
             "update": {"$set": {"status": "completed"}}},
            get("v", view),
            {"op": "update", "collection": "snapshot_manifests", "filter": {"_id": {"$oid": "65a1f00000000000000005d1"}},
             "update": {"$set": {"created_at": {"$now": -2000}, "completed_at": {"$now": -1995}}}},
            {"op": "update", "collection": "snapshot_manifests", "filter": {"_id": {"$oid": "65a1f00000000000000005d2"}},
             "update": {"$set": {"created_at": {"$now": -3000}, "completed_at": {"$now": -2995}}}},
            get("v", view),
            # No snapshot has finished: no backup, and no reconciliation row at all.
            {"op": "update", "collection": "snapshot_manifests", "filter": {"_id": {"$oid": "65a1f00000000000000005d4"}},
             "update": {"$set": {"status": "running"}}},
            get("v", f"/organizations/{other_org}/overview"),
        ],
    }

    # Snapshots: queued unless one is in progress, and the history newest first.
    shots = f"/organizations/{org}/snapshots"
    snapshots = {
        "name": "snapshots: queued once at a time, and the history newest first",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations",
             "documents": [organization(org, "mist-one"), organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "snapshot_manifests", "documents": [
                manifest(f"65a1f00000000000000006d{n}", -300 + 10 * n, "manual", "completed",
                         completed_at=None if n == 2 else {"$now": -295 + 10 * n})
                for n in range(1, 6)
            ] + [
                manifest("65a1f00000000000000006e1", -100, "initial", "partial", organization_id=other_org,
                         errors=[{"object_type": "wlans", "scope_id": None, "message": "timeout",
                                  "retryable": True}]),
            ]},
            login("v", "viewer@example.net"),
            login("o", "operator@example.net"),
            get("n", shots),
            get("v", shots),
            get("v", shots, query={"skip": "1", "limit": "2"}),
            get("v", shots, query={"skip": "-1", "limit": "201"}),
            get("v", shots, query={"limit": "0"}),
            get("v", "/organizations/nope/snapshots", query={"skip": "x"}),
            get("v", f"/organizations/{missing_org}/snapshots"),
            get("v", f"/organizations/{missing_org}/snapshots", query={"limit": "0"}),
            get("v", f"/organizations/{other_org}/snapshots"),
            send("n", "POST", shots, json={}),
            send("v", "POST", shots, json={}),
            send("v", "POST", shots, body="{nope", headers={"content-type": "application/json"}),
            send("o", "POST", shots, body="{nope", headers={"content-type": "application/json"}),
            send("o", "POST", shots),
            send("o", "POST", shots, json={"kind": "weekly"}),
            send("o", "POST", "/organizations/nope/snapshots", json={"kind": "weekly"}),
            send("o", "POST", f"/organizations/{missing_org}/snapshots", json={}),
            send("o", "POST", shots, json={}),
            send("o", "POST", shots, json={"kind": "manual"}),
            send("o", "POST", f"/organizations/{other_org}/snapshots", json={"kind": "reconciliation"}),
            get("v", shots, query={"limit": "1"}),
            # A snapshot whose run was lost no longer holds the slot.
            {"op": "update", "collection": "snapshot_manifests", "filter": {"active": True},
             "update": {"$set": {"updated_at": {"$now": -600}, "created_at": {"$now": -600}}}},
            send("o", "POST", shots, json={"kind": "initial"}),
            get("v", shots, query={"limit": "2"}),
        ],
    }

    # Two-person restore approvals: a request bound to the plan's digest, refused to its own requester, reopened
    # when it lapsed, and invalidated once the plan it was bound to changes.
    second_admin = "65a1f0000000000000000005"

    def planned(oid: str, minutes: int, actions: list, status: str = "planned", organization_id: str = org,
                mode: str = "exact") -> dict:
        return {"_id": {"$oid": oid}, "created_at": {"$now": minutes}, "updated_at": {"$now": minutes},
                "organization_id": {"$oid": organization_id}, "requested_by": {"$oid": OPERATOR}, "mode": mode,
                "include_dependencies": True, "requested_version_ids": [{"$oid": "65a1f00000000000000000d2"}],
                "baseline_snapshot_id": None, "superseded_by": None, "target_at": {"$now": -60}, "status": status,
                "actions": actions, "warnings": [], "preflight_errors": [], "credential_actor": None,
                "encrypted_delegated_credential": None, "delegated_credential_expires_at": None,
                "started_at": None, "completed_at": None, "failure_action_order": None, "task_id": None}

    def step(order: int, object_type: str = "wlans", kind: str = "update", scope: str = "org", **fields: object) -> dict:
        document = {"logical_object_id": {"$oid": f"65a1f00000000000000007{order:02x}"},
                    "source_version_id": {"$oid": "65a1f00000000000000000d2"}, "baseline_version_id": None,
                    "order": order, "action": kind, "scope": scope, "object_type": object_type,
                    "object_name": f"Object {order}", "current_mist_id": f"mist-{order}",
                    "site_mist_id": None if scope == "org" else "site-1",
                    "protected_configuration": {"name": f"Object {order}", "psk": {
                        "$encrypted": "v1:not-a-real-ciphertext", "$fingerprint": f"fp{order}"}},
                    "expected_current_hash": "v2:abc", "depends_on": [], "reference_remap": {}, "reason": "restore",
                    "status": "pending", "resulting_mist_id": None, "error": None, "outcome_unknown": False,
                    "compensates_action_order": None, "applied_hash": None, "written_configuration": None,
                    "resulting_site_mist_id": None}
        document.update(fields)
        return document

    approvals_path = f"/organizations/{org}/approvals"
    policy = {"enabled": True, "require_for_organization_scope": True, "require_for_exact_deletes": True,
              "object_count_threshold": 2, "sensitive_object_types": ["PSKs"], "expiry_hours": 6}
    approvals = {
        "name": "approvals: requested, decided by a second administrator, reopened and invalidated",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "users", "documents": [
                user(hash_password, second_admin, "second@example.net", "administrator")]},
            {"op": "insert", "collection": "organizations", "documents": [
                {**organization(org, "mist-one"), "approval_policy": policy}, organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "restore_operations", "documents": [
                planned("65a1f00000000000000008a1", -30, [
                    step(2, "psks", "delete", "site"), step(1), step(3, "sites", "create", "org",
                                                                   reference_remap={"b": "2", "a": "1"})]),
                planned("65a1f00000000000000008a2", -29, [step(1)], status="completed"),
                planned("65a1f00000000000000008a3", -28, [step(1)], organization_id=other_org),
                planned("65a1f00000000000000008a4", -27, [step(1)]),
                planned("65a1f00000000000000008a5", -26, [step(1, "maps", "delete")], mode="non_destructive"),
                planned("65a1f00000000000000008a6", -25, [step(1)]),
                planned("65a1f00000000000000008a7", -24, []),
                planned("65a1f00000000000000008a8", -23, [step(n, f"type{n % 6}") for n in range(7)],
                        organization_id=other_org),
            ]},
            {"op": "insert", "collection": "restore_approvals", "documents": [
                approval("65a1f00000000000000009a4", -27, "65a1f00000000000000008a4", status="rejected",
                         decided_by={"$oid": ADMIN}, decided_by_email="admin@example.net",
                         decided_at={"$now": -26}, decision_reason="no"),
                approval("65a1f00000000000000009a6", -25, "65a1f00000000000000008a6"),
                approval("65a1f00000000000000009b1", -40, "65a1f00000000000000008b1"),
            ]},
            login("v", "viewer@example.net"),
            login("o", "operator@example.net"),
            login("a", "admin@example.net"),
            login("s", "second@example.net"),
            # Who may ask, and what a request must name.
            send("n", "POST", approvals_path, json={"restore_operation_id": "65a1f00000000000000008a1"}),
            send("v", "POST", approvals_path, json={"restore_operation_id": "65a1f00000000000000008a1"}),
            send("v", "POST", approvals_path, body="{nope", headers={"content-type": "application/json"}),
            send("o", "POST", approvals_path, body="{nope", headers={"content-type": "application/json"}),
            send("o", "POST", approvals_path),
            send("o", "POST", approvals_path, json={}),
            send("o", "POST", approvals_path, json={"restore_operation_id": "nope", "extra": 1}),
            send("o", "POST", approvals_path, json=["65a1f00000000000000008a1"]),
            send("o", "POST", "/organizations/nope/approvals", json={"restore_operation_id": "nope"}),
            send("v", "POST", "/organizations/nope/approvals", json={"restore_operation_id": "nope"}),
            send("o", "POST", f"/organizations/{missing_org}/approvals", json={"restore_operation_id": "x"}),
            send("v", "POST", f"/organizations/{missing_org}/approvals", json={"restore_operation_id": "x"}),
            send("o", "POST", approvals_path, json={"restore_operation_id": "65a1f00000000000000008a3"}),
            send("o", "POST", approvals_path, json={"restore_operation_id": "65a1f00000000000000008ff"}),
            send("o", "POST", approvals_path, json={"restore_operation_id": "65a1f00000000000000008a2"}),
            send("o", "POST", approvals_path, json={"restore_operation_id": "65a1f00000000000000008a4"}),
            # A plan the policy flags on every rule, then the same request again.
            send("o", "POST", approvals_path, json={"restore_operation_id": "65a1f00000000000000008a1"},
                 save={"first": "id"}),
            send("o", "POST", approvals_path, json={"restore_operation_id": "65a1f00000000000000008a1"}),
            send("a", "POST", approvals_path, json={"restore_operation_id": "65a1f00000000000000008a5"},
                 save={"own": "id"}),
            send("a", "POST", approvals_path, json={"restore_operation_id": "65a1f00000000000000008a7"}),
            send("o", "POST", f"/organizations/{other_org}/approvals",
                 json={"restore_operation_id": "65a1f00000000000000008a8"}),
            # Reading the queue: newest first, by status, each status brought up to date.
            get("n", approvals_path),
            get("v", approvals_path),
            get("v", approvals_path, query={"status": "pending", "limit": "2"}),
            get("v", approvals_path, query={"status": "pending", "skip": "2"}),
            get("v", approvals_path, query={"status": "invalidated"}),
            get("v", approvals_path, query={"status": "open", "skip": "-1", "limit": "101"}),
            get("v", approvals_path, query={"limit": "0"}),
            get("v", "/organizations/nope/approvals", query={"limit": "0"}),
            get("v", f"/organizations/{missing_org}/approvals", query={"limit": "0"}),
            get("v", f"/organizations/{other_org}/approvals"),
            get("v", f"{approvals_path}/{{first}}"),
            get("v", f"{approvals_path}/nope"),
            get("v", "/organizations/nope/approvals/nope"),
            get("v", f"{approvals_path}/65a1f00000000000000009ff"),
            get("v", f"/organizations/{other_org}/approvals/{{first}}"),
            # Deciding: administrators only, never the requester, once.
            send("o", "POST", f"{approvals_path}/{{first}}/approve", json={}),
            send("n", "POST", f"{approvals_path}/{{first}}/approve", json={}),
            send("n", "POST", f"{approvals_path}/{{first}}/approve", body="{nope",
                 headers={"content-type": "application/json"}),
            send("a", "POST", f"{approvals_path}/{{first}}/approve", body="{nope",
                 headers={"content-type": "application/json"}),
            send("a", "POST", f"{approvals_path}/{{first}}/approve"),
            send("a", "POST", f"{approvals_path}/{{first}}/approve", json={"reason": "x" * 1001}),
            send("a", "POST", f"{approvals_path}/{{first}}/approve", json={"reason": 5}),
            send("a", "POST", f"{approvals_path}/nope/approve", json={"reason": 5}),
            send("a", "POST", "/organizations/nope/approvals/nope/approve", json={"reason": 5}),
            send("a", "POST", f"/organizations/{missing_org}/approvals/nope/approve", json={}),
            send("a", "POST", f"{approvals_path}/65a1f00000000000000009ff/approve", json={}),
            send("a", "POST", f"/organizations/{other_org}/approvals/{{first}}/approve", json={}),
            send("a", "POST", f"{approvals_path}/{{own}}/approve", json={}),
            send("a", "POST", f"{approvals_path}/{{own}}/reject", json={"reason": "mine"}),
            send("a", "POST", f"{approvals_path}/{{first}}/approve", json={"reason": "Looks right ✓"}),
            send("s", "POST", f"{approvals_path}/{{first}}/reject", json={"reason": "late"}),
            send("s", "POST", f"{approvals_path}/{{own}}/reject", json={"reason": None}),
            send("s", "POST", f"{approvals_path}/{{own}}/approve", json={}),
            send("a", "POST", f"{approvals_path}/65a1f00000000000000009a4/approve", json={}),
            # A stored approval whose digest is not its plan's is invalidated when read; deciding it is refused.
            send("a", "POST", f"{approvals_path}/65a1f00000000000000009a6/approve", json={}),
            get("v", f"{approvals_path}/65a1f00000000000000009a6"),
            # An approval whose plan is gone.
            get("v", f"{approvals_path}/65a1f00000000000000009b1"),
            # A lapsed request expires when read, and asking again reopens it for whoever asks.
            {"op": "update", "collection": "restore_approvals",
             "filter": {"restore_operation_id": {"$oid": "65a1f00000000000000008a8"}},
             "update": {"$set": {"expires_at": {"$now": -1}}}},
            get("v", f"/organizations/{other_org}/approvals"),
            # With the first request's notification gone from the feed, reopening asks again.
            {"op": "update", "collection": "notifications", "filter": {}, "update": {"$set": {"dedupe_key": None}}},
            send("a", "POST", f"/organizations/{other_org}/approvals",
                 json={"restore_operation_id": "65a1f00000000000000008a8"}),
            # The plan changes after approval: the approval no longer applies until it is asked for again.
            {"op": "update", "collection": "restore_operations", "filter": {"_id": {"$oid": "65a1f00000000000000008a1"}},
             "update": {"$set": {"actions.0.expected_current_hash": "v2:moved"}}},
            get("v", approvals_path, query={"status": "approved"}),
            get("v", f"{approvals_path}/{{first}}"),
            send("s", "POST", approvals_path, json={"restore_operation_id": "65a1f00000000000000008a1"}),
            send("s", "POST", f"{approvals_path}/{{first}}/approve", json={}),
            send("a", "POST", f"{approvals_path}/{{first}}/approve", json={}),
            # Progress is not part of what was reviewed.
            {"op": "update", "collection": "restore_operations", "filter": {"_id": {"$oid": "65a1f00000000000000008a1"}},
             "update": {"$set": {"actions.1.status": "completed", "actions.1.resulting_mist_id": "x"}}},
            get("v", f"{approvals_path}/{{first}}"),
            # A secret encrypted again under the same fingerprint is the same plan; a different secret is not.
            {"op": "update", "collection": "restore_operations", "filter": {"_id": {"$oid": "65a1f00000000000000008a1"}},
             "update": {"$set": {"actions.1.protected_configuration.psk": {
                 "$encrypted": "v1:another-ciphertext", "$fingerprint": "fp1"}}}},
            get("v", f"{approvals_path}/{{first}}"),
            {"op": "update", "collection": "restore_operations", "filter": {"_id": {"$oid": "65a1f00000000000000008a1"}},
             "update": {"$set": {"actions.1.protected_configuration.psk": {
                 "$encrypted": "v1:another-ciphertext", "$fingerprint": "fp-other"}}}},
            get("v", f"{approvals_path}/{{first}}"),
            get("v", approvals_path),
            # The periodic sweep expires what nobody read since its window closed.
            {"op": "update", "collection": "restore_approvals", "filter": {"status": "pending"},
             "update": {"$set": {"expires_at": {"$now": -1}}}},
            {"op": "job", "name": "restores.expire_approvals"},
            {"op": "job", "name": "restores.expire_approvals"},
        ],
    }

    # The restore janitors: delegated credentials that lapsed before their restore ran, and running restores whose
    # worker went silent. Each captured Mist session is signed out, best effort.
    def session(cookie: str) -> str:
        return "mist-session:" + json.dumps({"cookie": cookie, "csrf": f"csrf-{cookie}",
                                              "origin": "https://manage.mist.com"})

    def held(oid: str, minutes: int, status: str, credential: object = None, organization_id: str = org,
             expires: object = None, actions: list | None = None, updated: int = -60) -> dict:
        document = planned(oid, -90, actions if actions is not None else [step(1)], status=status,
                           organization_id=organization_id)
        document.update({"updated_at": {"$now": updated}, "delegated_credential_expires_at": expires,
                         "credential_actor": "admin@example.net",
                         "encrypted_delegated_credential": None if credential is None else seal(
                             credential, f"restore:{oid}") if not isinstance(credential, tuple) else seal(
                             credential[0], credential[1])})
        return document

    def acted(order: int, status: str, **fields: object) -> dict:
        return step(order, status=status, **fields)

    gone_org = "65a1f00000000000000000a8"
    janitors = {
        "name": "restore janitors: lapsed delegated credentials and silent restore workers",
        "settings": {"RESTORE_WORKER_HEARTBEAT_TIMEOUT_MINUTES": "15"},
        "steps": [
            {"op": "insert", "collection": "organizations", "documents": [
                organization(org, "mist-one"), organization(other_org, "mist-two", "emea_01"),
                {**organization(gone_org, "mist-gone"), "cloud_region": "mars_01"}]},
            {"op": "mist", "routes": {"POST /api/v1/logout": [{"status": 200, "json": {}}, {"drop": True},
                                                              {"status": 500, "body": "down"}]}},
            {"op": "insert", "collection": "restore_operations", "documents": [
                held("65a1f0000000000000000ae1", -90, "planned", session("s1"), expires={"$now": -1}),
                held("65a1f0000000000000000ae2", -90, "queued", "an-api-token", expires={"$now": -5}),
                held("65a1f0000000000000000ae3", -90, "planned", session("s3"), expires={"$now": 10}),
                held("65a1f0000000000000000ae4", -90, "running", session("s4"), expires={"$now": -5}, updated=-1),
                held("65a1f0000000000000000ae5", -90, "queued", (session("s5"), "restore:elsewhere"),
                     expires={"$now": -5}),
                held("65a1f0000000000000000ae6", -90, "planned", None, expires={"$now": -5}),
                held("65a1f0000000000000000ae7", -90, "planned", session("s7"), organization_id=other_org,
                     expires={"$now": -5}),
                held("65a1f0000000000000000ae8", -90, "planned", "mist-session:{nope", expires={"$now": -5}),
                held("65a1f0000000000000000ae9", -90, "planned", session("s9"), organization_id=missing_org,
                     expires={"$now": -5}),
                held("65a1f0000000000000000aea", -90, "queued", session("s10"), organization_id=gone_org,
                     expires={"$now": -5}),
                held("65a1f0000000000000000aeb", -90, "completed", session("s11"), expires={"$now": -5}),
                held("65a1f0000000000000000aec", -90, "planned",
                     "mist-session:" + json.dumps({"cookie": 5, "csrf": "c", "origin": "o"}), expires={"$now": -5}),
                held("65a1f0000000000000000aed", -90, "planned", session("s13"), expires={"$now": -5}),
            ]},
            {"op": "job", "name": "restores.expire_credentials"},
            {"op": "job", "name": "restores.expire_credentials"},
            # Silent workers: whatever reached Mist, or may have, keeps compensation available.
            {"op": "insert", "collection": "restore_operations", "documents": [
                held("65a1f0000000000000000af1", -90, "running", session("r1"), expires={"$now": 30}, updated=-20,
                     actions=[acted(1, "completed", applied_hash="v2:x"), acted(4, "executing"),
                              acted(2, "executing"), acted(3, "pending")]),
                held("65a1f0000000000000000af2", -90, "running", None, updated=-16,
                     actions=[acted(1, "failed", error="refused"), acted(2, "pending")]),
                held("65a1f0000000000000000af3", -90, "running", session("r3"), updated=-14,
                     actions=[acted(1, "executing")]),
                held("65a1f0000000000000000af4", -90, "running", session("r4"), organization_id=other_org,
                     updated=-30, actions=[acted(1, "completed"), acted(2, "executing")]),
                held("65a1f0000000000000000af5", -90, "completed", session("r5"), updated=-60,
                     actions=[acted(1, "executing")]),
                held("65a1f0000000000000000af6", -90, "running", None, updated=-15, actions=[
                    acted(1, "failed", outcome_unknown=True), acted(2, "skipped", outcome_unknown=True)]),
                held("65a1f0000000000000000af7", -90, "running", None, updated=-25, actions=[]),
            ]},
            {"op": "insert", "collection": "restore_operation_state", "documents": [
                {"_id": {"$oid": "65a1f0000000000000000bf4"}, "created_at": {"$now": -90},
                 "updated_at": {"$now": -90}, "organization_id": {"$oid": other_org},
                 "operation_id": {"$oid": "65a1f0000000000000000af4"}, "plan_hash": "x", "triggered_rules": [],
                 "safety_snapshot": [], "verification": None,
                 "compensates_operation_id": {"$oid": "65a1f0000000000000000aeb"},
                 "compensation_operation_id": None},
            ]},
            {"op": "insert", "collection": "restore_leases", "documents": [
                {"_id": {"$oid": "65a1f0000000000000000cf1"}, "organization_id": {"$oid": org},
                 "holder_operation_id": {"$oid": "65a1f0000000000000000af1"}, "acquired_at": {"$now": -30},
                 "expires_at": {"$now": -5}},
                {"_id": {"$oid": "65a1f0000000000000000cf2"}, "organization_id": {"$oid": other_org},
                 "holder_operation_id": {"$oid": "65a1f0000000000000000ae3"}, "acquired_at": {"$now": -30},
                 "expires_at": {"$now": 10}},
            ]},
            {"op": "mist", "routes": {"POST /api/v1/logout": [{"status": 204, "body": ""}]}},
            {"op": "job", "name": "restores.recover_interrupted"},
            {"op": "job", "name": "restores.recover_interrupted"},
        ],
    }

    # Restore reads: the objects a restore can write back with their facets, the operations with their approval,
    # and the verification each one recorded.
    restores_path = f"/organizations/{org}/restores"
    targets_path = f"{restores_path}/targets"
    site_a, site_b, site_lost = "site-alpha", "site-beta", "site-lost"

    def target(oid: str, object_type: str, name: str, organization_id: str = org, site: object = None,
               **fields: object) -> dict:
        return logical(oid, object_type, name, -100, organization_id=organization_id, site=site, **fields)

    def kept(oid: str, logical_id: str, number: int, minutes: int, deleted: bool = False,
             organization_id: str = org) -> dict:
        return version(oid, logical_id, number, "deleted" if deleted else "updated", {"n": number}, minutes,
                       organization_id=organization_id, is_deleted=deleted)

    def verified(oid: str, operation: str, verification: object, organization_id: str = org) -> dict:
        return {"_id": {"$oid": oid}, "created_at": {"$now": -50}, "updated_at": {"$now": -50},
                "organization_id": {"$oid": organization_id}, "operation_id": {"$oid": operation},
                "plan_hash": "x", "triggered_rules": [], "safety_snapshot": [], "verification": verification,
                "compensates_operation_id": None, "compensation_operation_id": None}

    restore_reads = {
        "name": "restore reads: targets and their facets, operations with their approval, verification",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations", "documents": [
                {**organization(org, "mist-one"), "approval_policy": policy}, organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "logical_objects", "documents": [
                target("65a1f0000000000000000d01", "sites", "Alpha HQ", current_mist_id=site_a),
                target("65a1f0000000000000000d02", "sites", "beta branch", current_mist_id=site_b),
                target("65a1f0000000000000000d03", "sites", "Lost site", current_mist_id=site_lost, is_deleted=True),
                target("65a1f0000000000000000d04", "wlans", "Guest (5 GHz)"),
                target("65a1f0000000000000000d05", "wlans", "guest", site=site_a),
                target("65a1f0000000000000000d06", "wlans", "Corp", site=site_b),
                target("65a1f0000000000000000d07", "networks", "Corp-LAN"),
                target("65a1f0000000000000000d08", "devices", "AP Lobby", site=site_lost),
                target("65a1f0000000000000000d09", "wlans", "Removed", is_deleted=True),
                target("65a1f0000000000000000d0a", "wlans", "Only deleted"),
                target("65a1f0000000000000000d0b", "wlans", "No versions"),
                target("65a1f0000000000000000d0c", "maps", "Floor 1", site=site_a),
                target("65a1f0000000000000000d0d", "wlans", "Elsewhere", organization_id=other_org),
                target("65a1f0000000000000000d0e", "sites", "Alpha shadow", organization_id=other_org,
                       current_mist_id=site_b),
                # A site known only to another organization names nothing here.
                target("65a1f0000000000000000d0f", "sites", "Foreign", organization_id=other_org,
                       current_mist_id="site-foreign"),
                target("65a1f0000000000000000d10", "wlans", "Visitor", site="site-foreign"),
                # Sites are listed by name, not by id.
                target("65a1f0000000000000000d11", "sites", "Zulu depot", current_mist_id="site-aaa"),
                target("65a1f0000000000000000d12", "devices", "AP Yard", site="site-aaa"),
                *[target(f"65a1f0000000000000001d{n:02x}", "networks", f"Net {n}", organization_id=other_org)
                  for n in range(30)],
            ]},
            {"op": "insert", "collection": "object_versions", "documents": [
                kept("65a1f0000000000000000e01", "65a1f0000000000000000d01", 1, -90),
                kept("65a1f0000000000000000e02", "65a1f0000000000000000d02", 1, -89),
                kept("65a1f0000000000000000e03", "65a1f0000000000000000d03", 1, -88),
                kept("65a1f0000000000000000e04", "65a1f0000000000000000d04", 1, -87),
                kept("65a1f0000000000000000e05", "65a1f0000000000000000d04", 2, -86),
                kept("65a1f0000000000000000e06", "65a1f0000000000000000d04", 3, -85, deleted=True),
                kept("65a1f0000000000000000e07", "65a1f0000000000000000d05", 4, -84),
                kept("65a1f0000000000000000e08", "65a1f0000000000000000d06", 1, -83),
                kept("65a1f0000000000000000e09", "65a1f0000000000000000d07", 1, -82),
                kept("65a1f0000000000000000e0a", "65a1f0000000000000000d08", 2, -81),
                kept("65a1f0000000000000000e0b", "65a1f0000000000000000d09", 1, -80),
                kept("65a1f0000000000000000e0c", "65a1f0000000000000000d09", 2, -79, deleted=True),
                kept("65a1f0000000000000000e0d", "65a1f0000000000000000d0a", 1, -78, deleted=True),
                kept("65a1f0000000000000000e0e", "65a1f0000000000000000d0c", 1, -77),
                kept("65a1f0000000000000000e0f", "65a1f0000000000000000d0d", 1, -76, organization_id=other_org),
                kept("65a1f0000000000000000e10", "65a1f0000000000000000d0e", 1, -75, organization_id=other_org),
                # A version filed under the wrong organization is not this one's.
                kept("65a1f0000000000000000e11", "65a1f0000000000000000d0b", 1, -74, organization_id=other_org),
                kept("65a1f0000000000000000e12", "65a1f0000000000000000d0f", 1, -73, organization_id=other_org),
                kept("65a1f0000000000000000e13", "65a1f0000000000000000d10", 1, -72),
                kept("65a1f0000000000000000e14", "65a1f0000000000000000d11", 1, -71),
                kept("65a1f0000000000000000e15", "65a1f0000000000000000d12", 1, -70),
                *[kept(f"65a1f0000000000000001e{n:02x}", f"65a1f0000000000000001d{n:02x}", 1, -60 + n,
                       organization_id=other_org) for n in range(30)],
            ]},
            {"op": "insert", "collection": "restore_operations", "documents": [
                {**planned("65a1f0000000000000000f01", -40, [
                    step(2, "psks", "delete", "site", depends_on=[{"$oid": "65a1f0000000000000000701"}],
                         baseline_version_id={"$oid": "65a1f0000000000000000e05"}),
                    step(1, status="completed", resulting_mist_id="mist-new"),
                    step(3, "maps", "update", "site", status="failed", error="refused", outcome_unknown=True,
                         protected_configuration={"name": "Floor", "nested": {"secret": "hidden", "list": [
                             {"password": "pw", "keep": 1.5}]},}),
                ], status="compensation_available"),
                   "baseline_snapshot_id": {"$oid": "65a1f00000000000000000bb"},
                   "delegated_credential_expires_at": {"$now": 20}, "started_at": {"$now": -35},
                   "completed_at": {"$now": -34}, "failure_action_order": 3, "task_id": "task-1",
                   "credential_actor": "admin@example.net", "warnings": ["careful"],
                   "preflight_errors": ["one", "two"]},
                planned("65a1f0000000000000000f02", -30, [step(1, "wlans", "update", "site")],
                        mode="non_destructive"),
                {**planned("65a1f0000000000000000f03", -20, [], status="queued"),
                 "delegated_credential_expires_at": {"$now": 20},
                 "superseded_by": {"$oid": "65a1f0000000000000000f02"}},
                planned("65a1f0000000000000000f04", -10, [step(1)]),
                planned("65a1f0000000000000000f05", -5, [step(1)], organization_id=other_org),
            ]},
            {"op": "insert", "collection": "restore_approvals", "documents": [
                approval("65a1f0000000000000000fa1", -39, "65a1f0000000000000000f01", status="approved",
                         decided_by={"$oid": ADMIN}, decided_by_email="admin@example.net",
                         decided_at={"$now": -38}, decision_reason="fine"),
            ]},
            {"op": "insert", "collection": "restore_operation_state", "documents": [
                verified("65a1f0000000000000000fb1", "65a1f0000000000000000f01", {
                    "verified": True, "checks": [
                        {"label": "Read-after-write: Object 1", "status": "ok", "detail": None},
                        {"label": "Snapshot", "status": "failed", "detail": "late"},
                        {"label": "Monitoring", "status": "skipped"}],
                    "post_snapshot_id": "snap-1", "monitoring_session_ids": ["m1", "m2"]}),
                verified("65a1f0000000000000000fb2", "65a1f0000000000000000f02", None),
                verified("65a1f0000000000000000fb3", "65a1f0000000000000000f03", {}),
                verified("65a1f0000000000000000fb4", "65a1f0000000000000000f05", {"verified": True},
                         organization_id=other_org),
            ]},
            login("v", "viewer@example.net"),
            login("o", "operator@example.net"),
            # An approval bound to the plan as it stands, which a later read finds still pending.
            send("o", "POST", approvals_path, json={"restore_operation_id": "65a1f0000000000000000f04"}),
            # Who may read restores, and the organization checks before the role.
            get("n", targets_path),
            get("v", targets_path),
            get("v", "/organizations/nope/restores/targets", query={"limit": "0"}),
            get("o", "/organizations/nope/restores/targets", query={"limit": "0", "scope": "x"}),
            get("v", f"/organizations/{missing_org}/restores/targets"),
            get("o", f"/organizations/{missing_org}/restores"),
            # Targets: newest restorable version, site names, facets each ignoring the filter they drive.
            get("o", targets_path),
            get("o", f"/organizations/{other_org}/restores/targets"),
            get("o", f"/organizations/{other_org}/restores/targets", query={"skip": "25"}),
            get("o", targets_path, query={"scope": "site"}),
            get("o", targets_path, query={"scope": "org"}),
            get("o", targets_path, query={"scope": "everything"}),
            get("o", targets_path, query={"site_id": site_a}),
            get("o", targets_path, query={"site_id": site_lost}),
            get("o", targets_path, query={"object_type": "wlans"}),
            get("o", targets_path, query={"object_type": "wlans", "site_id": site_b}),
            get("o", targets_path, query={"object_type": "", "site_id": ""}),
            get("o", targets_path, query={"q": "  GUEST "}),
            get("o", targets_path, query={"q": "(5"}),
            get("o", targets_path, query={"q": "lan"}),
            get("o", targets_path, query={"q": "   "}),
            get("o", targets_path, query={"q": "corp", "scope": "site", "object_type": "wlans"}),
            get("o", targets_path, query={"skip": "2", "limit": "3"}),
            get("o", targets_path, query={"skip": "50"}),
            get("o", targets_path, query={"skip": "-1", "limit": "201"}),
            get("o", targets_path, query={"limit": "200", "skip": "x"}),
            # Operations newest first, with their approval brought up to date and the policy's verdict.
            get("v", restores_path),
            get("o", restores_path),
            get("o", restores_path, query={"skip": "1", "limit": "2"}),
            get("o", restores_path, query={"limit": "101"}),
            get("o", restores_path, query={"limit": "0", "skip": "-2"}),
            get("o", "/organizations/nope/restores", query={"limit": "0"}),
            get("o", f"/organizations/{other_org}/restores"),
            # One operation.
            get("o", f"{restores_path}/65a1f0000000000000000f01"),
            get("o", f"{restores_path}/65a1f0000000000000000f03"),
            get("o", f"{restores_path}/65a1f0000000000000000f05"),
            get("o", f"{restores_path}/65a1f0000000000000000fff"),
            get("o", f"{restores_path}/nope"),
            get("o", "/organizations/nope/restores/nope"),
            get("v", f"{restores_path}/65a1f0000000000000000f01"),
            get("n", f"{restores_path}/65a1f0000000000000000f01"),
            # A plan that changed after its approval invalidates it on the next read.
            {"op": "update", "collection": "restore_operations",
             "filter": {"_id": {"$oid": "65a1f0000000000000000f04"}},
             "update": {"$set": {"actions.0.object_name": "Renamed"}}},
            get("o", f"{restores_path}/65a1f0000000000000000f04"),
            # Verification: what was recorded, with its defaults, or a placeholder before the run.
            get("o", f"{restores_path}/65a1f0000000000000000f01/verification"),
            get("o", f"{restores_path}/65a1f0000000000000000f02/verification"),
            get("o", f"{restores_path}/65a1f0000000000000000f03/verification"),
            get("o", f"{restores_path}/65a1f0000000000000000f04/verification"),
            get("o", f"{restores_path}/65a1f0000000000000000f05/verification"),
            get("o", f"{restores_path}/nope/verification"),
            get("v", f"{restores_path}/65a1f0000000000000000f01/verification"),
            get("v", f"/organizations/{missing_org}/restores/nope/verification"),
        ],
    }

    # Guardian's investigation reads: the root, its published runs and every attempt, one run, and tenancy. Rust's
    # report lists the outage phase's sites where Python's lists its per-device monitoring rows, so both are left out.
    apart = {"unshared_report_sections": ["devices", "sites"]}
    g_done, g_waiting, g_broken_root, g_no_root, g_foreign, g_unreadable = (
        "65a1f0000000000000000701", "65a1f0000000000000000702", "65a1f0000000000000000703",
        "65a1f0000000000000000704", "65a1f0000000000000000705", "65a1f0000000000000000706")
    r_done, r_waiting, r_broken = ("65a1f0000000000000000711", "65a1f0000000000000000712",
                                   "65a1f0000000000000000713")
    run_early, run_failed, run_final, run_unreadable, run_running, run_foreign = (
        "65a1f0000000000000000721", "65a1f0000000000000000722", "65a1f0000000000000000723",
        "65a1f0000000000000000724", "65a1f0000000000000000725", "65a1f0000000000000000726")

    def oid(text: str) -> dict:
        return {"$oid": text}

    def guardian_run(oid_: str, root: str, kind: str, attempt: int, state: str, organization_id: str = org,
                     **fields: object) -> dict:
        document = {"_id": oid(oid_), "created_at": {"$now": -100}, "updated_at": {"$now": -90},
                    "organization_id": oid(organization_id), "investigation_id": oid(root),
                    "audit_id": "audit-0701", "kind": kind, "attempt": attempt, "state": state,
                    "started_at": {"$now": -100}, "finished_at": {"$now": -96}, "deadline_at": {"$now": -96},
                    "failure_reason": None, "retained_until": None}
        document.update(fields)
        return document

    def guardian_result(run: str, kind: str, peak: str, current: str, recovery: str, coverage: str,
                        **fields: object) -> dict:
        document = {"run_id": oid(run), "run_kind": kind, "evaluated_at": {"$now": -40}, "peak": peak,
                    "current": current, "recovery": recovery, "confidence": "low", "coverage": coverage,
                    "sources": ["monitoring"], "impacted_devices": [], "impacted_device_count": 0,
                    "summary": f"Peak {peak}, now {current}"}
        document.update(fields)
        return document

    target = {"device_mac": None, "site_id": "site-paris", "port_id": None, "wlan_id": "wlan-guest"}
    paris_site = {"site_id": "site-paris", "state": "final", "evaluation_id": "65a1f00000000000000007e1",
                  "checks_run": 3, "pushed_at": None, "grade": "possibly", "flagged": "possibly",
                  "flagged_at": None, "recovered_at": None, "overlapping": False,
                  "last_error": None, "peak": "warning", "current": "none", "status": "satisfied",
                  "checks": [], "signals": [], "received": 2, "impacted": [], "more_impacted": 0}
    device = {"mac": "aabbccddee01", "site_id": "site-paris", "name": "ap-1", "peak": "warning", "current": "none"}
    rich = {
        "anchor": {"changed_at": {"$now": -120}, "source": "audit"},
        "as_of": {"$now": -97},
        "change": [{"id": "A1", "logical_object_id": "65a1f00000000000000007d1", "version": 2,
                    "attribute": "auth", "paths": [["auth", "psk"]], "paths_complete": True}],
        "change_omitted": 1,
        "evidence": [
            {"id": "E1", "source": "monitoring", "kind": "service_health", "title": "Outage checks at Paris",
             "captured_at": {"$now": -97}, "window": {"start": {"$now": -120}, "end": {"$now": -97}},
             "scope": {"site_ids": ["site-paris"], "device_macs": ["aabbccddee01"]}, "collection": "complete",
             "representation": "full", "payload": paris_site, "detail": ""},
            {"id": "E2", "source": "deployment", "kind": "deployment", "title": "Configuration pushes",
             "captured_at": {"$now": -97}, "window": None, "scope": {"site_ids": [], "device_macs": []},
             "collection": "partial", "representation": "digest", "payload": {"devices": {"configured": 2}},
             "detail": "One device did not report"},
            {"id": "E3", "source": "rule:wlan-psk", "kind": "configuration", "title": "WLAN settings",
             "captured_at": {"$now": -98}, "collection": "error", "representation": "full",
             "detail": "Mist answered 503"},
            {"id": "E5", "source": "mcp:search_events", "kind": "reference", "title": "Events at Paris",
             "captured_at": {"$now": -98}, "collection": "complete", "representation": "full",
             "payload": {"results": [1, 2.5, None, True, "x", {"nested": []}]}},
        ],
        "ledger": [{"atom_id": "A1", "target": target, "resolution": "claimed", "obligation_ids": ["O1"],
                    "uncovered_paths": []}],
        "ledger_omitted": 0,
        "obligations": [{"obligation": {"id": "O1", "owner": "wlan-psk", "change_ref": "A1",
                                        "paths": [["auth", "psk"]], "role": "observation", "kind": "rule",
                                        "target": target, "metric": None, "empty_policy": None},
                         "status": {"status": "satisfied", "reason": None, "evidence_ids": ["E1"]}}],
        "obligations_omitted": 2,
        "monitoring": {"statuses": {"O2": {"status": "satisfied", "reason": None, "evidence_ids": ["E1"]}},
                       "peak": "warning", "current": "none",
                       "findings": [{"text": "Clients dropped at Paris", "severity": "warning",
                                     "evidence_ids": ["E1"]}],
                       "impacted_devices": [{"mac": "aabbccddee01", "severity": "warning", "evidence_ids": ["E1"]}],
                       "gaps": []},
        "deployment": {"statuses": {}, "peak": "none", "current": "none", "findings": [], "impacted_devices": [],
                       "gaps": ["One device did not report"]},
        "rules": {"wlan-psk": {"statuses": {"O1": {"status": "unsatisfied", "reason": "Mist answered 503",
                                                   "evidence_ids": []}},
                               "peak": "info", "current": "none", "findings": [], "impacted_devices": [],
                               "gaps": []}},
        "agent": {"concluded": True, "reason": None, "peak": "warning", "current": "none", "confidence": "low",
                  "summary": "Clients dropped briefly after the PSK change", "evidence_ids": ["E1"],
                  "findings": [{"text": "Roaming failures at Paris", "severity": "warning", "evidence_ids": ["E1"]}],
                  "impacted_devices": [], "gaps": []},
        "verdict": {"peak": "warning", "current": "none", "recovery": "recovered", "confidence": "low",
                    "coverage": "complete", "sources": ["monitoring", "agent"], "summary": "Peak warning, recovered",
                    "gaps": [{"source": "deployment", "text": "One device did not report"}],
                    "impacted_devices": [device], "impacted_devices_omitted": 1},
        "steps": [{"turn": 1, "action": "call", "tool": "search_events", "ok": True, "ms": 12.5},
                  {"turn": 2, "action": "report", "cited": ["E1"]}],
        "steps_omitted": 0,
        "budget": {"model_turns": 2, "mcp_calls": 1, "rule_reads": 1},
    }
    final_verdict = {"peak": "info", "current": "info", "recovery": "none", "confidence": "medium",
                     "coverage": "partial", "sources": ["monitoring"], "summary": "Peak info, still info",
                     "gaps": [], "impacted_devices": [], "impacted_devices_omitted": 0}
    guarded = f"/organizations/{org}/change-groups"
    guardian_reads = {
        "name": "guardian investigation reads: the root, its runs and attempts, one run, and tenancy",
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations",
             "documents": [organization(org, "mist-one"), organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "audit_change_groups", "documents": [
                change_group(g_done, "audit-0701", -120, changed_objects=[psk]),
                change_group(g_waiting, "audit-0702", -10, changed_objects=[psk]),
                change_group(g_broken_root, "audit-0703", -30, changed_objects=[psk]),
                change_group(g_no_root, "audit-0704", -20, changed_objects=[psk]),
                change_group(g_foreign, "audit-0705", -20, organization_id=other_org, changed_objects=[psk]),
                # A group no model of it loads: its root is never looked for.
                change_group(g_unreadable, "audit-0706", -20, changed_objects=[psk], impact_severity="bogus"),
            ]},
            {"op": "insert", "collection": "guardian_investigations", "documents": [
                # Done: the early run published, a failed final attempt, then the final run published.
                {"_id": oid(r_done), "created_at": {"$now": -119}, "updated_at": {"$now": -40},
                 "organization_id": oid(org), "audit_id": "audit-0701", "changed_at": {"$now": -120},
                 "anchor_known": True, "status": "done", "status_reason": "Final run published",
                 "next_check_at": None, "claim": None, "attempts": {"early": 1, "final": 2},
                 "early_run_id": oid(run_early), "final_run_id": oid(run_final),
                 "result": guardian_result(run_final, "final", "info", "info", "none", "partial",
                                           impacted_devices=[device], impacted_device_count=3),
                 "retained_until": None},
                # Waiting, with its early attempt running under a committed claim.
                {"_id": oid(r_waiting), "created_at": {"$now": -9}, "updated_at": {"$now": -2},
                 "organization_id": oid(org), "audit_id": "audit-0702", "changed_at": {"$now": -10},
                 "anchor_known": False, "status": "waiting", "status_reason": None, "next_check_at": {"$now": 1},
                 "claim": {"token": oid(run_running), "kind": "early", "lease_until": {"$now": 3}, "attempt": 1,
                           "started_at": {"$now": -2}, "final_forced": False},
                 "attempts": {"early": 1, "final": 0}, "early_run_id": None, "final_run_id": None,
                 "result": None, "retained_until": None},
                # Done without a reason: no model of it loads.
                {"_id": oid(r_broken), "organization_id": oid(org), "audit_id": "audit-0703",
                 "changed_at": {"$now": -30}, "anchor_known": True, "status": "done", "status_reason": None,
                 "next_check_at": None, "claim": None, "attempts": {"early": 0, "final": 0}},
                # The root of the group no model loads.
                {"_id": oid("65a1f0000000000000000715"), "organization_id": oid(org), "audit_id": "audit-0706",
                 "changed_at": {"$now": -20}, "anchor_known": True, "status": "waiting",
                 "next_check_at": {"$now": 5}},
                # Another organization's root.
                {"_id": oid("65a1f0000000000000000714"), "organization_id": oid(other_org),
                 "audit_id": "audit-0705", "changed_at": {"$now": -20}, "anchor_known": True,
                 "status": "waiting", "next_check_at": {"$now": 5}},
            ]},
            {"op": "insert", "collection": "guardian_runs", "documents": [
                guardian_run(run_early, r_done, "early", 1, "succeeded", **rich),
                # A date where a payload holds JSON: counted, never shown.
                guardian_run(run_unreadable, r_done, "early", 2, "succeeded", verdict=final_verdict, evidence=[
                    {"id": "E1", "source": "mcp:search_events", "kind": "reference", "title": "Events",
                     "captured_at": {"$now": -98}, "collection": "complete", "representation": "full",
                     "payload": {"at": {"$now": -98}}}]),
                # Succeeded without a verdict.
                guardian_run("65a1f0000000000000000727", r_waiting, "final", 1, "succeeded",
                             audit_id="audit-0702"),
                guardian_run(run_failed, r_done, "final", 1, "failed", started_at={"$now": -70},
                             finished_at={"$now": -66}, deadline_at={"$now": -66},
                             failure_reason="The model did not answer",
                             budget={"model_turns": 10, "mcp_calls": 0, "rule_reads": 3}),
                guardian_run(run_final, r_done, "final", 2, "succeeded", started_at={"$now": -44},
                             finished_at={"$now": -40}, deadline_at={"$now": -40}, verdict=final_verdict),
                guardian_run(run_running, r_waiting, "early", 1, "running", audit_id="audit-0702",
                             started_at={"$now": -2}, finished_at=None, deadline_at={"$now": 2}),
                # Another organization's run naming the first investigation.
                guardian_run(run_foreign, r_done, "final", 1, "failed", organization_id=other_org,
                             failure_reason="Not this tenant's"),
            ]},
            get("n", f"{guarded}/{g_done}/guardian"),
            login("v", "viewer@example.net"),
            get("v", f"{guarded}/{g_done}/guardian", **apart),
            get("v", f"{guarded}/{g_waiting}/guardian", **apart),
            get("v", f"{guarded}/{g_broken_root}/guardian"),
            get("v", f"{guarded}/{g_no_root}/guardian"),
            get("v", f"{guarded}/{g_foreign}/guardian"),
            get("v", f"/organizations/{other_org}/change-groups/{g_foreign}/guardian", **apart),
            get("v", f"{guarded}/{g_unreadable}/guardian"),
            get("v", f"{guarded}/65a1f00000000000000007ff/guardian"),
            get("v", f"{guarded}/x/guardian"),
            get("v", "/organizations/nope/change-groups/x/guardian"),
            get("v", f"/organizations/{missing_org}/change-groups/x/guardian"),
            get("v", f"/organizations/{missing_org}/change-groups/{g_done}/guardian"),
            # One run: published or not, only through the investigation that owns it.
            get("v", f"{guarded}/{g_done}/guardian/runs/{run_early}", **apart),
            get("v", f"{guarded}/{g_done}/guardian/runs/{run_failed}", **apart),
            get("v", f"{guarded}/{g_done}/guardian/runs/{run_final}", **apart),
            get("v", f"{guarded}/{g_waiting}/guardian/runs/{run_running}", **apart),
            get("v", f"{guarded}/{g_done}/guardian/runs/{run_unreadable}"),
            get("v", f"{guarded}/{g_waiting}/guardian/runs/65a1f0000000000000000727"),
            get("v", f"{guarded}/{g_done}/guardian/runs/{run_running}"),
            get("v", f"{guarded}/{g_done}/guardian/runs/{run_foreign}"),
            get("v", f"{guarded}/{g_waiting}/guardian/runs/{run_early}"),
            get("v", f"{guarded}/{g_no_root}/guardian/runs/{run_early}"),
            get("v", f"{guarded}/{g_broken_root}/guardian/runs/{run_early}"),
            get("v", f"{guarded}/{g_foreign}/guardian/runs/{run_early}"),
            get("v", f"{guarded}/{g_done}/guardian/runs/y"),
            get("v", f"{guarded}/x/guardian/runs/y"),
            get("v", "/organizations/nope/change-groups/x/guardian/runs/y"),
            get("v", f"/organizations/{missing_org}/change-groups/x/guardian/runs/y"),
            get("n", f"{guarded}/{g_done}/guardian/runs/{run_early}"),
        ],
    }

    # With Guardian on, the change list, the detail and the overview carry each audit's Guardian summary, and the
    # overview buckets the returned rows; an excluded change, a past view and another tenant's root carry none.
    s_published, s_pending, s_none, s_broken, s_excluded, s_foreign_root = (
        "65a1f0000000000000000731", "65a1f0000000000000000732", "65a1f0000000000000000733",
        "65a1f0000000000000000734", "65a1f0000000000000000735", "65a1f0000000000000000736")

    def summary_root(audit: str, status: str, organization_id: str = org, **fields: object) -> dict:
        document = {"_id": {"$oid": "65a1f00000000000000007" + format(int(audit[-2:]) + 0x40, "02x")},
                    "created_at": {"$now": -60}, "updated_at": {"$now": -30},
                    "organization_id": oid(organization_id), "audit_id": audit, "changed_at": {"$now": -60},
                    "anchor_known": True, "status": status, "status_reason": None,
                    "next_check_at": {"$now": 1}, "claim": None, "attempts": {"early": 0, "final": 0},
                    "early_run_id": None, "final_run_id": None, "result": None, "retained_until": None}
        document.update(fields)
        return document

    guardian_summaries = {
        "name": "guardian summaries on the change list, the detail and the overview while Guardian is on",
        "settings": {"GUARDIAN_ENABLED": "true"},
        "steps": [
            staff(hash_password),
            {"op": "insert", "collection": "organizations",
             "documents": [organization(org, "mist-one"), organization(other_org, "mist-two")]},
            {"op": "insert", "collection": "audit_change_groups", "documents": [
                change_group(s_published, "audit-0731", -90, changed_objects=[psk]),
                change_group(s_pending, "audit-0732", -50, changed_objects=[psk]),
                change_group(s_none, "audit-0733", -40, changed_objects=[psk]),
                change_group(s_broken, "audit-0734", -30, changed_objects=[psk]),
                change_group(s_excluded, "audit-0735", -20, message="Add Asset \"Badge\"",
                             changed_objects=[touched("assets", "Badge", event="created", site=paris,
                                                      scope="site")]),
                change_group(s_foreign_root, "audit-0736", -10, changed_objects=[psk]),
            ]},
            {"op": "insert", "collection": "guardian_investigations", "documents": [
                summary_root("audit-0731", "done", status_reason="Final run published", next_check_at=None,
                             attempts={"early": 0, "final": 1}, final_run_id=oid(run_final),
                             result=guardian_result(run_final, "final", "warning", "none", "recovered",
                                                    "complete", impacted_devices=[device],
                                                    impacted_device_count=2)),
                summary_root("audit-0732", "waiting"),
                # Done without a reason: no model of it loads.
                summary_root("audit-0734", "done", next_check_at=None),
                # The excluded change's root, never shown.
                summary_root("audit-0735", "waiting"),
                # Another organization's root for an audit of this one.
                summary_root("audit-0736", "waiting", organization_id=other_org),
            ]},
            login("v", "viewer@example.net"),
            get("v", f"/organizations/{org}/change-groups"),
            get("v", f"/organizations/{org}/change-groups", query={"as_of": {"$now": -5}}),
            get("v", f"/organizations/{org}/change-groups/{s_published}"),
            get("v", f"/organizations/{org}/change-groups/{s_pending}"),
            get("v", f"/organizations/{org}/change-groups/{s_none}"),
            get("v", f"/organizations/{org}/change-groups/{s_broken}"),
            get("v", f"/organizations/{org}/change-groups/{s_excluded}"),
            get("v", f"/organizations/{org}/change-groups/{s_foreign_root}"),
            get("v", f"/organizations/{org}/change-groups/{s_published}", query={"as_of": {"$now": -5}}),
            get("v", f"/organizations/{org}/overview"),
            get("v", f"/organizations/{org}/overview", query={"counts_only": "true"}),
            get("v", f"/organizations/{org}/overview", query={"as_of": {"$now": -5}}),
            {"op": "update", "collection": "guardian_investigations", "filter": {},
             "update": {"$set": {"organization_id": oid(other_org)}}},
            # No row carries a projection: the overview leaves the card out.
            get("v", f"/organizations/{org}/overview"),
        ],
    }

    # The same data with Guardian off: no row, detail or overview carries a summary, and the card is left out.
    guardian_off = {
        "name": "guardian summaries stay out of the change list, the detail and the overview while Guardian is off",
        "steps": [step for step in guardian_summaries["steps"] if step.get("op") != "update"][:-1],
    }

    return [bootstrap, sign_in, lifetimes, throttle, bearer, totp_user, enrollment, second_factor, passkeys,
            passkey_sign_in, profile, email_change, password, sessions, administration, invitations, delivery,
            single_origin, ai_settings, ai_provider, smtp_settings, production_mail, refused_mail, notifications, onboarding, managing, mist_sign_in,
            history, diffs, ai_diff, change_list, change_detail, search, point_in_time, overview, snapshots, approvals, janitors,
            restore_reads, guardian_reads, guardian_summaries, guardian_off,
            behind_proxy, trusted_network, trusting_all, guard, cors]
