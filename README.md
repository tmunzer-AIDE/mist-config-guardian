# Mist Config Guardian

Standalone configuration history, point-in-time recovery, and post-change impact
monitoring for Juniper Mist.

The application stores only a read-only Mist service token for unattended
backup and monitoring. Every Mist write requires a freshly authenticated
administrator's delegated Mist super-user credential.

Sign in with Mist using your email, password, cloud region, and an authenticator
code if Mist MFA is enabled. The deployment must already have an active local
account with the same email; its application role and enrolled application MFA
still apply. Mist sign-in does not create accounts or grant application roles.

Restore and compensation authorization accept either an administrator API token
or Mist email/password with an optional MFA code. They automatically use the
target organization's saved cloud region and verify organization-level write
access before queuing. Passwords and MFA codes are never persisted. Only the
resulting session cookies and CSRF token are encrypted for the operation, subject
to the existing delegated credential expiry and cleanup. The worker attempts to
log out of Mist when execution ends. SSO-only Mist accounts should use an API
token for restores and a local account to sign in to this application.

The integration uses Mist's [HTTP login/session API](https://www.juniper.net/documentation/us/en/software/mist/api/http/getting-started/how-to-get-started),
not HTTP Basic authentication. No Mist API token is created by signing in.

## Repository layout

```text
backend/                       FastAPI API and Celery workers
frontend/                      Angular application
helm/mist-config-guardian/     Kubernetes Helm chart
docs/product-specification.md  Approved product and technical baseline
docs/openapi.json              Published API contract
docker-compose.yml             Local and single-node deployment
```

## Local development

Requirements: Python 3.13, uv, Node.js, and npm.

```bash
cp .env.example .env
make install
make check
make backend
make frontend
```

The API runs at `http://localhost:8000` and the Angular development server at
`http://localhost:4200`. The development server proxies `/api` to the API, so
sign-in cookies are same-origin.

## API contract

`docs/openapi.json` is the contract the browser application and any integration
are written against. It is generated from the code, so `make check` fails when
the two disagree. Regenerate it after changing any endpoint:

```bash
make openapi
```

The document records what the schemas alone cannot: the two ways a client
authenticates, how the three roles nest, the difference between the stored
read-only service token and the delegated administrator credential every Mist
write requires, and the header that makes writes refuse while a client is
browsing a past point in time. Outside production the same document is browsable
at `http://localhost:8000/docs`.

### Compatibility changes

`configuration_hash` has been **removed** from the object version responses of
`GET /api/v1/organizations/{organization_id}/objects/{logical_object_id}/versions`
and `GET /api/v1/organizations/{organization_id}/point-in-time/objects/{logical_object_id}`.

The digest was taken over the plaintext configuration while those responses
carry the same configuration with its secrets redacted. Publishing both let any
reader confirm a guessed secret offline: they hold every other field, so one
hash per guess is enough. A client that read the field for change detection
should compare `version` instead, or use the diff endpoint, which reports what
actually differs.

The stored digest is now a keyed HMAC and carries a `v2:` prefix. It is derived
from `CREDENTIAL_ENCRYPTION_KEY`, so it shares that key's lifecycle: rotating
the key means re-encrypting stored secrets and re-hashing alongside them.
Digests written before this change are still recognised wherever one is
compared, and the `hashes.backfill_configuration_hashes` worker task rewrites
them in the background, so no deployment step is required.

`last_seen` is no longer shown or exported as a configuration change. It joins
`created_time` and `modified_time` in the one metadata set every comparison
ignores, so the configuration diff page, the diff JSON export
(`GET /api/v1/organizations/{organization_id}/diff/export`) and its RFC 6902
JSON-Patch form all omit it — the patch no longer carries an operation for
`last_seen` either. Snapshot hashing and change detection already ignored the
field: it records when a device last reported in, not when its configuration
changed, so a diff that listed it reported a change nobody made. A client that
counted operations in an exported patch, or diffed the exported diffs, will see
fewer entries for device objects after this upgrade.

A production deployment whose resolved `public_base_url` is `http` now
**refuses to start**. This is the URL invitation emails build activation links
from, and a production deployment already forces `session_cookie_secure`, so
an `http` origin could never have held a session even before this check
existed — the refusal surfaces a pre-existing misconfiguration rather than
creating one, but it is a behaviour change on upgrade: such a deployment that
previously started will now fail at boot until its origin is corrected to
`https` (or `PUBLIC_BASE_URL` is set to the correct `https` origin). Relatedly,
`PUBLIC_BASE_URL` may now need to be set explicitly whenever more than one
`CORS_ORIGINS` entry is configured, since the canonical origin can no longer
be derived from a single unambiguous choice.

## Interface design

The interface is built on the Homelab UI design system. Every screen uses it;
the original token, primitive and legacy style files are gone. The redesign
proposal and mockups are linked from the project's design notes.

- `frontend/src/styles/homelab/` holds the design system's `homelab-ui.css` and
  `components.css`, shipped unchanged, plus the bundled Manrope font and its
  licence. They are imported into the `homelab` cascade layer, so project and
  component styles win over them without extra specificity.
- `frontend/src/styles/_project.scss` adapts the shell to this app.
- The theme (System, Light or Dark) is chosen in Your account and remembered in
  the browser; `frontend/public/theme-init.js` applies it before first paint.
- No deployment contacts an external font CDN.

## Docker Compose

Replace every development secret in `.env`, then run:

```bash
docker compose up --build
```

The application is served at `http://localhost:8080`. Guardian stays off unless
`GUARDIAN_ENABLED` is set to `true` in the shell or in the project's `.env`; the
API and both workers read the same value.

## Helm

The chart includes `questions.yaml` for guided installation in Rancher-compatible
catalog UIs. Configure the container images, workload sizing, the datastores,
networking, and application secrets through the form.

### Python or Rust backend

`backend` picks which backend runs the release, on the same MongoDB data. With
`python` (the default) the chart runs the API, the Celery worker and scheduler,
Redis, InfluxDB and the nginx frontend. With `rust` it runs one Rust service,
built from `backend-rs/Dockerfile` with the `with-ui` target, that does all of
that and serves the web application; only MongoDB stays. The Redis and InfluxDB
volumes are kept while the Rust service runs, so switching back finds them.

Back up MongoDB first, then switch an existing release:

```bash
make rust-image    # builds and pushes the image, prints its tag
helm upgrade config-guardian ./helm/mist-config-guardian \
  --namespace mist --reset-then-reuse-values \
  --set backend=rust --set rustImage.tag=<the printed tag> --wait --timeout 10m
```

Use `--reset-then-reuse-values` (Helm 3.14 or later), or pass the release's own
values with `-f`: plain `--reuse-values` keeps the previous chart's defaults and
leaves out keys this chart added, such as `rustImage.repository`.

Switching back is the same upgrade with `--set backend=python`. Signed-in
sessions do not carry over in either direction, so everyone signs in again.
The Rust service grades each change's impact per site (the Impact pages) while
`rust.outageDetection` is `true`; Python's per-device monitoring sessions are
not used by it. Never run both backends' jobs on one database at once: the
upgrade removes the Python worker and scheduler as it starts the Rust service.

Set `config.guardianEnabled` to `true` to run Guardian, the audit impact
investigation. It is `false` by default: no investigation is started, the pages
show nothing for it, and the per-device monitoring verdicts, badges and
notifications are unaffected either way. The setting is also available in the
Rancher Workloads form. ConfigMap checksums roll the API, worker and scheduler
when it changes. For an existing release, preserve its values:

```bash
helm upgrade config-guardian ./helm/mist-config-guardian \
  --namespace mist --reuse-values \
  --set config.guardianEnabled=true --wait --timeout 5m
```

Use your own release name and namespace if different. Guardian additionally
requires AI provider configuration in the application, and reads the Mist MCP
endpoint in `config.mistMcpUrl`. Per audit it spends at most 2 runs x 2 attempts
x (10 model turns + 7 MCP calls + 8 rule reads), plus one MCP catalogue
discovery per attempt. Changing this value does not promote audit verdicts to
production.

The engine Guardian replaced left five collections behind:
`impact_investigations`, `investigation_revisions`,
`impact_model_request_artifacts`, `impact_adjudications` and `neighbor_bindings`.
Nothing reads or writes them any more. After the release is rolled out, an
operator can remove them:

```bash
cd backend && uv run python ../scripts/drop-legacy-impact-collections.py          # report only
cd backend && uv run python ../scripts/drop-legacy-impact-collections.py --apply  # drop them
```

It reports each collection with its document count, drops nothing without
`--apply`, touches no other collection, and can be re-run safely.

MongoDB, Redis, and InfluxDB are deployed with the release by default, each with
a persistent volume. Set `mongodb.enabled`, `redis.enabled`, or
`influxdb.enabled` to `false` to point the application at an existing service
through `config` instead.

By default, the chart reads sensitive settings from the Secret named by
`existingSecret`. It must contain `SECRET_KEY`, `BOOTSTRAP_ADMIN_TOKEN`,
`CREDENTIAL_ENCRYPTION_KEY`, and `INFLUXDB_TOKEN`, plus the datastore
credentials for whichever datastores are bundled:

| Key | Required when |
|---|---|
| `MONGODB_ROOT_USERNAME` | `mongodb.enabled` |
| `MONGODB_ROOT_PASSWORD` | `mongodb.enabled` |
| `REDIS_PASSWORD` | `redis.enabled` |

Each bundled datastore refuses unauthenticated connections. Both passwords are
placed in a connection URI, so keep them to characters that need no
percent-encoding: letters, digits, and any of `-._~`. The URIs are assembled
inside the pod from the Secret, so no password is written to a ConfigMap or
into the rendered manifest.

### Rotating the MongoDB credentials

**`MONGODB_ROOT_USERNAME` and `MONGODB_ROOT_PASSWORD` are set at first install
only.** MongoDB creates the account when its data directory is empty and then
keeps it there. On a release that already has a volume, changing them in the
Secret changes what the application presents and not what the database expects:
the probes stop authenticating, and the pod restarts until it is put back.

The chart cannot rotate the password for you — doing so needs the *old* one,
which the Secret no longer holds once you have edited it. Rotate in this order
instead:

```bash
kubectl exec -it deploy/<release>-mist-config-guardian-mongodb --   mongosh --quiet -u <username> -p <old password> --authenticationDatabase admin   --eval 'db.getSiblingDB("admin").changeUserPassword("<username>", "<new password>")'
```

Then update `MONGODB_ROOT_PASSWORD` in the Secret and restart the application:

```bash
kubectl rollout restart deploy -l app.kubernetes.io/instance=<release>
```

### Rotating the Redis password

`REDIS_PASSWORD` has no such constraint — Redis reads it when the container
starts — but a changed Secret does not restart anything on its own.

When the chart manages the Secret (`secrets.create`), it does: every pod that
reads the Secret carries a digest of it, so `helm upgrade` rolls Redis and the
application together. Expect connection errors for the few seconds the two
sides are on different passwords.

When the Secret is managed elsewhere the chart cannot see its contents and that
digest never changes, so the restart is yours to do:

```bash
kubectl rollout restart deploy -l app.kubernetes.io/instance=<release>
```

The same digest is on the MongoDB and InfluxDB pods. For MongoDB that is
deliberate: a password changed in the Secret without the rotation above is a
mistake, and rolling the pod turns it into an authentication failure you can
see in the logs straight away rather than one that surfaces at some unrelated
restart weeks later.

For evaluation environments, the form can create this Secret by enabling
`secrets.create`. External secret management is recommended for production
because chart-managed secret values are retained in Helm release data.

### Passkeys and the public address

WebAuthn checks two things the chart has to be told: the origin the browser
reports, and the domain the credential is bound to. Both are derived, so a
normal install needs no setting of its own — `ingress.host` over HTTPS when the
ingress publishes the application, and otherwise the first entry of
`config.corsOrigins`. The scheme is always HTTPS because browsers offer
WebAuthn only in a secure context, so an application reached over plain HTTP on
a real hostname cannot register a passkey at all.

Set `config.webauthnOrigin` when the browser reaches the application at an
address neither of those describes — a proxy on a different domain, or a
non-standard port — and `config.webauthnRpId` to bind passkeys to a registrable
parent domain, which is the one way a credential works across sibling
hostnames. An origin that does not match what the browser sends is refused at
registration and at every later sign-in, and a passkey already registered
against one RP ID is not offered for another, so changing these invalidates the
passkeys enrolled before the change.

### Client addresses behind the ingress

Sign-in attempts are throttled per account and per client address. The API sees
the ingress controller's address on every request, so it reads the client from
`X-Forwarded-For`, believing only the hops listed in `config.forwardedAllowIps`.
The default trusts the private ranges a cluster network uses. Narrow it to the
ingress controller's pod network once you know it, so that a client on a private
network cannot name its own address. Never set it to `*`, which believes
whatever the client wrote in the header. If the API trusts none of the hops,
every client shares one address, and a hundred failed sign-ins from anyone lock
everyone out for the throttle window.

### Network policy

`networkPolicy.enabled` (on by default) denies every connection to every pod in
the release, then allows only the ones the application needs: the API, workers,
and scheduler reach the three datastores, and the browser reaches the frontend
and the API. Nothing else in the cluster can open a connection to MongoDB,
Redis, or InfluxDB.

Narrow the browser-facing rule to your ingress controller with
`networkPolicy.webIngressFrom`, which takes a list of `NetworkPolicyPeer`. It is
empty by default, meaning any source, because a controller's namespace and
labels differ between clusters.

Outbound traffic is unrestricted unless `networkPolicy.egress.enabled` is set.
It is off by default because the API and workers call the Mist cloud and, when
configured, an AI provider, and this chart cannot know what those resolve to.
When it is on, the pods may resolve DNS, reach their own datastores, and open
connections to `networkPolicy.egress.allowedDestinations` — by default the
public internet with the private ranges excluded.

**These objects require a CNI that enforces NetworkPolicy.** On a cluster
without one they are accepted and ignored, and the datastore passwords are then
the only thing standing between an unrelated pod and the data.

AI-assisted impact analysis is configured after deployment from the
Administration page. Its provider API key is encrypted before it is stored.

## Publishing a release

Authenticate to Docker Hub and configure a GitHub `origin` remote once. A
release is then published with one command:

```bash
docker login
make publish VERSION=0.2.0
```

The command:

1. Requires a clean Git working tree and a new semantic version.
2. Synchronizes the backend, frontend, environment example, Docker image tags,
   and Helm chart versions.
3. Runs the application checks and Helm validation.
4. Creates a release commit.
5. Publishes versioned and `latest` multi-architecture backend and frontend
   images to Docker Hub.
6. Creates an annotated `v<version>` tag and pushes the commit and tag to
   GitHub.

The default destination is `docker.io/tmunzer`. Override
`DOCKERHUB_NAMESPACE`, `DOCKER_REGISTRY`, `PLATFORMS`, `PUBLISH_LATEST`, or
`GIT_REMOTE` when needed:

```bash
make publish VERSION=0.2.0 DOCKERHUB_NAMESPACE=example PUBLISH_LATEST=false
```

To publish images without changing versions or Git history, use
`make publish-images`.
