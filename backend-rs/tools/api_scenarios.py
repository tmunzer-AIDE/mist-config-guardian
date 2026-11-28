"""The request scenarios `gen_api.py` runs against the Python API and the Rust API test replays.

A scenario is plain data, so both sides run exactly the same thing. Steps:

- ``request``: ``client`` (a browser with its own cookies), ``method``, ``path``, and optionally ``json``, ``form``,
  ``body`` (raw text), ``query``, ``headers``, ``csrf`` (echo the CSRF cookie in its header), ``bearer`` and ``save``
  (``{name: "path.in.json"}`` for later steps). ``{"$var": name}`` and ``"{name}"`` in a value use what was saved.
- ``insert``: documents into a collection, in extended JSON, with ``{"$now": minutes}`` for a time relative to the
  run.
- ``shift``: move the named date fields of the matching documents by a number of minutes.
- ``update``: an update_many, for a state no request produces on its own.
- ``token``: sign a bearer token with ``claims`` (``iat`` and ``exp`` in minutes from now), under the service's secret
  key or another ``key``.
"""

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


def SCENARIOS(hash_password) -> list[dict]:  # noqa: N802 - read as a constant by gen_api.py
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

    return [bootstrap, sign_in, lifetimes, throttle, bearer, totp_user, guard, cors]
