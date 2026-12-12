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
backend-rs/                    Rust backend: the API, jobs and scheduler in one service
frontend/                      Angular application, served by that service
helm/mist-config-guardian/     Kubernetes Helm chart
docs/product-specification.md  Approved product and technical baseline
docker-compose.yml             Local and single-node deployment
```

The Python backend (FastAPI, Celery, Redis and InfluxDB) that this service
replaced on the same MongoDB data was removed after the switch; git history up
to `v0.9.4` still has it.

## Local development

Requirements: Rust (see `backend-rs/Cargo.toml` for the minimum version),
Node.js and npm, and a MongoDB 8 server.

```bash
cp .env.example .env    # set MONGODB_URL=mongodb://localhost:27017 to run outside Docker
make install
make check              # add GUARDIAN_TEST_MONGODB_URL=mongodb://localhost:27017 for the MongoDB tests
make backend
make frontend
```

The API runs at `http://localhost:8000` and the Angular development server at
`http://localhost:4200`. The development server proxies `/api` to the API, so
sign-in cookies are same-origin. `backend-rs/README.md` describes the service,
its settings and its tests.

## API contract

The browser application and any integration are written against the API under
`/api/v1`. Its shapes are the ones the Python backend published, held in place
by the request-by-request recordings `backend-rs` is tested against. Routes
and fields added since are optional, so a client of that API keeps working.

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
compared, and a background job rewrites them, so no deployment step is
required.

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

The Angular app uses the Homelab UI **Instrument** catalogue. The shipped
stylesheet and helpers live in `frontend/public/instrument/`. Layout and the
self-hosted IBM Plex fonts are loaded through `frontend/src/styles.scss`.
The account menu and account settings share a System, Light or Dark preference
that `frontend/public/theme-init.js` applies before first paint.

On **Impact**, search loaded changes by object, actor, audit ID or evidence.
Status counts follow the search. The table shows 25 rows at a time. If the
evaluation list is incomplete, use **Load more evaluations**. A change without
a matching verdict stays unknown until the list is complete. Change history
contributes up to 500 records. **Changes** provides access to older history.

The detail view compares the degraded share before and after the push. A rise
from 1.2% to 21.4% is a worsening of 20.2 percentage points. Missing readings
and differences appear as dashes. An open flag can mean recovery has yet to be
confirmed. See [the detection rules](backend-rs/README.md) for collection and
replay details.

## Docker Compose

Replace every development secret in `.env`, then run:

```bash
docker compose up --build
```

The application is served at `http://localhost:8080` by one container, with
MongoDB beside it. Guardian stays off unless `GUARDIAN_ENABLED` is set to `true`
in the shell or in the project's `.env`.

## Helm

The chart includes `questions.yaml` for guided installation in Rancher-compatible
catalog UIs. Configure the container images, workload sizing, the datastores,
networking, and application secrets through the form.

The release runs one service, the `-api` Deployment, from the image
`docker.io/tmunzer/mist-config-guardian-rs` (built from `backend-rs/Dockerfile`
with the `with-ui` target). It serves the API and the web application and runs
the jobs and the scheduler; MongoDB is its only datastore. Replicas share the
job queue and the scheduler through MongoDB. `config.outageDetection` (on by
default) grades each change's impact per site, which the Impact pages show.

To run an image built from a commit rather than a release:

```bash
make image    # builds and pushes the image, prints its tag
helm upgrade config-guardian ./helm/mist-config-guardian \
  --namespace mist --reset-then-reuse-values \
  --set image.tag=<the printed tag> --wait --timeout 10m
```

Use `--reset-then-reuse-values` (Helm 3.14 or later), or pass the release's own
values with `-f`: plain `--reuse-values` keeps the previous chart's defaults.

### Upgrading a release that ran the Python backend

Back up MongoDB first. Charts up to git tag `v0.9.4` ran the Python backend, or
the Rust service with `backend: rust`. Their `backend`, `rustImage`, `rust`,
`frontendImage`, `redis`, `influxdb` and `workerReplicaCount` values are gone:
set `image.tag` (the `rustImage.tag` you ran) and `config.outageDetection`
instead. The chart refuses `backend: python`. The upgrade removes the Python
worker, scheduler, frontend, Redis and InfluxDB workloads if they still run.
Signed-in sessions do not carry over from the Python backend, so everyone signs
in again.

The Redis and InfluxDB volumes are kept, annotated so that no later upgrade or
uninstall deletes them, so rolling back to a revision made with the `v0.9.4`
chart (`helm rollback`) still finds that backend's data. Delete them by hand
once that is out of the question:

```bash
kubectl -n mist delete pvc config-guardian-mist-config-guardian-redis config-guardian-mist-config-guardian-influxdb
```

The Secret's `INFLUXDB_TOKEN` and `REDIS_PASSWORD` keys are no longer read.
With `secrets.create`, the chart keeps writing them while the release values
still carry `secrets.influxdbToken` and `secrets.redisPassword`, so the upgrade
leaves the Secret, and with it MongoDB, untouched. Remove those two values to
drop the keys; that changes the Secret's digest and restarts MongoDB once.

Set `config.guardianEnabled` to `true` to run Guardian, the audit impact
investigation. It is `false` by default: no investigation is started, the pages
show nothing for it, and the Impact pages are unaffected either way. The
setting is also available in the Rancher Workloads form. A ConfigMap checksum
rolls the service when it changes. For an existing release, preserve its values:

```bash
helm upgrade config-guardian ./helm/mist-config-guardian \
  --namespace mist --reset-then-reuse-values \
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
Nothing reads or writes them any more. After checking with
`db.getCollectionNames()` that they are the ones present, an operator can drop
them from the MongoDB shell, connected to the application database:

```js
["impact_investigations", "investigation_revisions", "impact_model_request_artifacts",
 "impact_adjudications", "neighbor_bindings"].forEach((name) => db.getCollection(name).drop())
```

MongoDB is deployed with the release by default, with a persistent volume. Set
`mongodb.enabled` to `false` to point the application at an existing server
through `config.mongodbUrl` instead.

By default, the chart reads sensitive settings from the Secret named by
`existingSecret`. It must contain `SECRET_KEY`, `BOOTSTRAP_ADMIN_TOKEN` and
`CREDENTIAL_ENCRYPTION_KEY`, plus `MONGODB_ROOT_USERNAME` and
`MONGODB_ROOT_PASSWORD` when `mongodb.enabled`.

The bundled MongoDB refuses unauthenticated connections. Its password is placed
in a connection URI, so keep it to characters that need no percent-encoding:
letters, digits, and any of `-._~`. The URI is assembled inside the pod from the
Secret, so no password is written to a ConfigMap or into the rendered manifest.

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

### Secret changes and restarts

A changed Secret does not restart anything on its own. When the chart manages
the Secret (`secrets.create`), it does: every pod that reads the Secret carries
a digest of it, so `helm upgrade` rolls them. When the Secret is managed
elsewhere the chart cannot see its contents and that digest never changes, so
the restart is yours to do:

```bash
kubectl rollout restart deploy -l app.kubernetes.io/instance=<release>
```

The same digest is on the MongoDB pod. That is deliberate: a password changed
in the Secret without the rotation above is a mistake, and rolling the pod turns
it into an authentication failure you can see in the logs straight away rather
than one that surfaces at some unrelated restart weeks later.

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

### Backup diagnostics

Operators can open **Checks → Backup diagnostics**. After a successful backup,
Guardian samples up to 25 currently active objects created by the time the backup
finished. It reads the stored versions at that instant, checks decryption and
hashes, and rehearses an update with the restore planner. **Check latest backup**
takes a fresh sample. Only the latest report is stored. The check never contacts
Mist or creates a restore operation. A passing sample leaves other objects, write
permissions and acceptance by Mist untested.

The same panel separates signature rejections, late configuration audits (more
than five minutes after the event timestamp), unmapped targets, duplicates and
ignored audits. Counters start when diagnostics are first recorded. Missing
timestamps cannot be classified as late. A rejected request alone cannot identify
its sender. Pending and failed receipts show current processing state across all
topics. Look up a Mist audit ID to check for a stored receipt. To investigate a
possible gap, compare an expected configuration audit against Mist delivery records.
An absent receipt can also mean an ignored action or an event predating capture.

### Impact feedback and retention

**Impact → Operator feedback** counts flagged changes across the selected period
before pagination. Each change contributes at most once. Conflicting reviews
are disputed. The confirmation share divides confirmed changes by confirmed
plus unrelated changes. Unreviewed and disputed changes have no effect on that
rate. Unresolved flags describe evidence gaps and can overlap any feedback group.

The normal band uses the higher of the pre-change rate and the same site's
historical mean for the corresponding UTC interval. It uses the affected cohort
where available. Traffic is measured as degraded samples divided by total samples.
This accounts for recurring busy hours without extra Mist requests or threshold
changes. It does not model local holidays or weekday schedules.

With outage detection enabled, set `OUTAGE_EVIDENCE_RETENTION_DAYS` (Helm
`config.outageEvidenceRetentionDays`) to 31–36500 to permanently compact
evidence in up to 100 closed evaluations per sweep. The default `0` keeps it.
Age is measured from the last update. Active evaluations and open flags are
protected. Grades, incident dates, device counts and feedback remain. Device
identifiers, scope details, signals, client evidence and error details are
removed from eligible evaluations. This does not expire backups or receipts.

### Live updates

Enable WebSocket upgrades for `/api/v1/live` at the reverse proxy and include the browser origin in
`CORS_ORIGINS` or set `PUBLIC_BASE_URL`. The client shares one authenticated socket per signed-in tab.
The server samples the timeline every minute, workspace revisions every 12 seconds
and active restores every two seconds. Changes refresh Overview, Impact, backup
status and the signed-in member's notifications. Restore reads require
operator access. Historical timelines use a single HTTP read. If the socket is unavailable, the client
uses HTTP until it receives a fresh snapshot.

### Metrics

Set `METRICS_TOKEN` (`secrets.metricsToken`, or a `METRICS_TOKEN` key in the
existing Secret) and the service answers `GET /metrics` in the Prometheus text
format to a request with `Authorization: Bearer <token>`. Without it the route
does not exist. `metrics.serviceMonitor.enabled=true` adds a Prometheus
Operator ServiceMonitor that reads the token from the release's Secret.

The legacy gauge `guardian_reconciliation_missed_changes` counts versions created
and objects marked deleted, including cascading deletions. A single event can
affect several objects. These counts cannot establish a delivery failure.
Overview shows them separately for the latest successful reconciliation.
Dismissing that note applies to one run, account and organization in this browser.

Request counters, latency and the following organization counters are per process.
Scrape each worker and sum rates across replicas. Use `organization_id` as the key.

- `guardian_mist_reads_total` counts instrumented configuration capture attempts
  and impact SLE reads separately by `kind`. It excludes other Mist traffic.
- `guardian_evaluations_total` counts attempted site checks and
  `guardian_evaluation_seconds_total` accumulates their elapsed wall time.
- `guardian_records_created_24h` is a database gauge for versions, receipts and
  evaluations over the last day. It measures record volume. Actual disk growth
  also depends on document sizes, indexes, retention and compression.

Use `max` across replicas for shared database gauges. Suggested alerts follow.

```promql
# No completed reconciliation for two days
time() - max by (organization) (guardian_snapshot_last_finished_timestamp_seconds{kind="reconciliation"}) > 172800
# The last webhook signature was invalid
max by (organization) (guardian_webhook_signature_valid) == 0
# The service token fails
max by (organization) (guardian_service_token_ok) == 0
# Jobs are waiting: no worker is taking them
max(guardian_jobs_oldest_due_seconds) > 300
# A change freeze is in effect (to hold deployments, or to annotate a dashboard)
max by (organization) (guardian_change_freeze_active) == 1
# A change likely caused impact
max by (organization) (guardian_impact_ongoing{grade="likely"}) > 0
# The Git mirror is failing, or has not been brought up to date for an hour
max by (organization) (guardian_git_mirror_ok) == 0
time() - max by (organization) (guardian_git_mirror_last_success_timestamp_seconds) > 3600
```

### Configuration checks

The Checks page reads each organization's stored configuration against a
small set of built-in rules and lists what they find, the most serious first:

| Rule | Severity |
| --- | --- |
| WLAN uses WEP or TKIP | Critical |
| WLAN is open, with no encryption and no portal | Warning |
| Guest WLAN lets clients reach each other | Warning |
| Guest portal is skipped when the cloud is unreachable | Warning |
| No password policy for Mist administrators | Warning |
| Two-factor authentication is not required | Warning |
| Webhook has no secret | Warning |
| Webhook is sent without verified TLS | Warning |
| WLAN does not offer WPA3 | Note |
| Mist sessions never time out when idle | Note |
| Rogue access point detection is off | Note |

The configuration is read within five minutes of a change. What the first
read finds is where the organization starts: it is listed, not announced.
After that, a warning or critical finding that a change causes raises a
notification naming who made the change, which your alert channels carry
(kind "Configuration checks"). Notes are only listed.

An operator can accept a finding, with a reason; it is then listed apart and
no longer counted. If it is fixed and later comes back, it is announced again.
An administrator can switch a rule off for an organization. The rules read
only what Guardian backs up, never a secret's value, and change nothing in
Mist. `guardian_config_findings{organization,severity}` counts the open ones.

### AI clients (MCP)

The service is also a read-only [Model Context Protocol](https://modelcontextprotocol.io)
server at `/mcp` on the same address as the application, so an AI client can
answer questions such as "what changed at HQ yesterday and did it break
anything?" from Guardian's own data.

1. In Settings, AI clients, an administrator creates an access token. It is
   shown once. It can be limited to some organizations and given an expiry.
2. In the client, add a remote MCP server (Streamable HTTP) with the URL
   `https://<your host>/mcp` and the header `Authorization: Bearer <token>`.
   With Claude Code:

   ```sh
   claude mcp add --transport http guardian https://<your host>/mcp \
     --header "Authorization: Bearer mcg_..."
   ```

A token can only read, as a viewer does: changes, impact evidence, objects,
versions, diffs and backups. It can never restore, approve or change a
setting. Whatever the client reads is sent to its AI provider, configuration
contents included, so give a token only to a client you trust with them.

### Git mirror

Guardian can keep each organization's configuration in a Git repository, as a
second copy you read, diff and search with your own tools. Restores still come
from Guardian. In Settings, Git mirror, an administrator gives an organization
a repository URL (`https://…/name.git`), a branch and an access token that can
push; changes are then pushed within five minutes, or at once with Push now.

- **Layout.** One JSON file per object, keys sorted:
  `org/<type>/<name>.<id>.json` for organization objects and
  `sites/<site>.<id>/<type>/<name>.<id>.json` for site objects. The first push
  is one commit of everything; after that each Mist change is one commit,
  authored by the administrator who made it and dated when Guardian saw it,
  with the audit id in the message. A deleted object's file is removed.
- **The branch belongs to Guardian.** If anything else moves the branch,
  Guardian's next push is a full commit on top that puts every file back as
  Guardian holds it and removes the rest. It never rewrites history. Give
  each organization its own branch or repository; two organizations on one
  branch are refused.
- **What is in the files.** Secrets (pre-shared keys, passwords, tokens) are
  written as `********`, so the mirror cannot restore them and a change to a
  secret alone makes no commit. Names and email addresses of Mist
  administrators appear as commit authors. Keep the repository private.
- **The token.** Use one that can write to this one repository only: a GitHub
  fine-grained token with Contents read and write, a GitLab project access
  token with `write_repository`, a Gitea or Forgejo token with repository
  write. It is encrypted with `CREDENTIAL_ENCRYPTION_KEY` and never shown
  again. The push is plain HTTPS from the API pod (no `git` binary, no SSH), so
  with `networkPolicy.egress.enabled` the Git host must be an allowed
  destination, and a host with a private certificate authority must be trusted
  by the pod. Production refuses `http` URLs.
- **When it fails.** The tab shows the error, a notification is raised once a
  day while it lasts (and sent to your alert channels), and
  `guardian_git_mirror_ok` reads 0.

### Change freezes

A change freeze is a period when nothing should change: a holiday peak, an
audit, a year-end close. In Settings, Change freezes, an administrator gives
it a name, a start, an end and the organizations it covers (or all of them).

Guardian does not sit between an administrator and Mist, so a freeze is
watched, not enforced:

- **Every change made during a freeze raises a critical notification** within
  about two minutes, naming who made it and what they changed, and linking to
  the change. Alert channels carry it under the kind "Changes during a freeze".
  More than three changes found in one minute are told in one notification.
- **What counts.** A change to something Guardian backs up, whoever made it: a
  restore made through Guardian during a freeze is announced too, and so is a
  change first recorded by the nightly reconciliation (up to a
  day after the freeze ends).
- **A freeze declared after it began** is watched from the moment it is
  declared: what changed before is listed, not announced.
- **In the app.** The Changes page says a freeze is in effect and marks the
  changes made during one; a change's own page says so too. Ended freezes stay
  listed with the number of changes made during them, until deleted.
- **Ending early.** End now on a freeze in effect, or edit its end.
- `guardian_change_freeze_active{organization}` reads 1 while a freeze covers
  the organization.

### Network policy

`networkPolicy.enabled` (on by default) denies every connection to every pod in
the release, then allows only the ones the application needs: the service
reaches MongoDB, and the browser reaches the service. Nothing else in the
cluster can open a connection to MongoDB.

Narrow the browser-facing rule to your ingress controller with
`networkPolicy.webIngressFrom`, which takes a list of `NetworkPolicyPeer`. It is
empty by default, meaning any source, because a controller's namespace and
labels differ between clusters.

Outbound traffic is unrestricted unless `networkPolicy.egress.enabled` is set.
It is off by default because the service calls the Mist cloud and, when
configured, an AI provider, and this chart cannot know what those resolve to.
When it is on, the service may resolve DNS, reach MongoDB, and open
connections to `networkPolicy.egress.allowedDestinations` — by default the
public internet with the private ranges excluded.

**These objects require a CNI that enforces NetworkPolicy.** On a cluster
without one they are accepted and ignored, and the MongoDB password is then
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
2. Synchronizes the backend, frontend, Docker image tag, and Helm chart
   versions.
3. Runs the application checks and Helm validation.
4. Creates a release commit.
5. Publishes the versioned and `latest` multi-architecture image to Docker Hub.
6. Creates an annotated `v<version>` tag and pushes the commit and tag to
   GitHub.

The default destination is `docker.io/tmunzer`. Override
`DOCKERHUB_NAMESPACE`, `DOCKER_REGISTRY`, `PLATFORMS`, `PUBLISH_LATEST`, or
`GIT_REMOTE` when needed:

```bash
make publish VERSION=0.2.0 DOCKERHUB_NAMESPACE=example PUBLISH_LATEST=false
```

To publish the image without changing versions or Git history, use
`make publish-images`; `make image` publishes one tagged with the commit.
