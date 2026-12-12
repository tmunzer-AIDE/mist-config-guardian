# backend-rs: the Rust backend for Mist Config Guardian

This is the backend of Mist Config Guardian: one process that serves the API and the web application and runs the
jobs and the scheduler, on MongoDB. It replaced the Python backend (FastAPI, Celery, Redis and InfluxDB) on the same
stored documents, and the Python code was then removed from the repository; git history up to v0.9.4 still has it.
Where this README and the code say "as Python does", they describe the behaviour the Rust code was held to.

`verify-db` only reads, so it can run against the production database.

## What is here

| Crate | What it holds |
| --- | --- |
| `guardian-core` | Pure code: the vault (AES-256-GCM, Python's contexts and key derivation), configuration hashes (`v2:` HMAC and the legacy SHA-256), canonical JSON identical to Python's `json.dumps`, secret protection and reveal, webhook payload hashes and signatures, the object registry exported from Python, and the relationship catalog restore plans from (`data/relationships.json`). |
| `guardian-store` | Typed documents for all 24 collections, with Python's field names, defaults and indexes, and a round-trip checker. |
| `guardian-jobs` | The job queue (MongoDB collection `jobs`, leases, heartbeats, retries, a sweeper) and the scheduler (`job_schedules`, one winner per slot). This replaces Celery, beat and Redis. |
| `guardian-server` | The `guardian` binary: `serve` (API, runner and scheduler, or one role) and `verify-db` (the compatibility gate). |

## Running

```sh
cargo build --release
MONGODB_URL=mongodb://localhost:27017 MONGODB_DB_NAME=mist_config_guardian ./target/release/guardian serve
```

`serve --role api|worker|all` (or `GUARDIAN_ROLE`) picks what the process runs. It reads the Python environment
variables (`MONGODB_URL`, `MONGODB_DB_NAME`, `CREDENTIAL_ENCRYPTION_KEY`, `SECRET_KEY`, `API_V1_PREFIX`, `ENVIRONMENT`,
...) with the same defaults and production checks, plus:

| Variable | Default | Meaning |
| --- | --- | --- |
| `GUARDIAN_LISTEN` | `0.0.0.0:8000` | HTTP address |
| `GUARDIAN_STATIC_DIR` | unset | Serve the built web application from here, with client-side routes falling back to `index.html` |
| `GUARDIAN_JOB_CONCURRENCY` | `4` | Jobs run at once |
| `GUARDIAN_JOB_LEASE_SECONDS` | `300` | A job whose runner stops renewing for this long is retried elsewhere |
| `GUARDIAN_SHUTDOWN_GRACE_SECONDS` | `30` | How long SIGTERM waits for running jobs |
| `GUARDIAN_LOG`, `GUARDIAN_LOG_FORMAT=json` | `info` | Log filter and format |
| `WEBHOOK_MAX_BODY_BYTES` | `1048576` | Larger webhook deliveries are refused with 413, as in Python |
| `DELETION_TRACKING` | `false` | Record deletions beyond Python's site cascade, for dependency-aware restore (below) |
| `EXTENDED_COVERAGE` | `false` | Snapshots also back up the object types Python never did (below) |
| `SIDE_CONTENT` | `false` | Snapshots also back up what objects keep behind a URL: floorplans, portal templates and images, device photos (below) |
| `SIDE_CONTENT_HOSTS` | empty | Comma-separated hosts side content may be read from, each with its subdomains; empty allows any public host |
| `METRICS_TOKEN` | empty | The bearer token `GET /metrics` asks for; empty turns the route off (404) |
| `OUTAGE_EVIDENCE_RETENTION_DAYS` | `0` | Permanently compact closed evaluation evidence after 31–36500 days when detection is enabled. Zero keeps all evidence. |
| `OUTAGE_DETECTION` | `false` | Evaluate each change with the redesigned outage detection and keep its verdicts in `outage_evaluations` (below) |

Under the API prefix it serves `/health`, `/ready` and the Mist webhook receiver
`POST /webhooks/mist/{organization_id}`, which stores receipts exactly as Python does and queues a `webhooks.process`
job for each. That job processes the receipt as `WebhookProcessingService.process` does: it adds the receipt to its
audit's change group, reads what the audit changed from the Mist API (`src/mist.rs`, the same requests, paging and
retries as the Python client) and appends a version when the configuration changed, or records the deletion. It then
rebuilds the change-group projection as `ChangeGroupProjector.rebuild` does (`src/projection.rs`): changed objects,
affected sites, the network-impact exclusions, and the summary, assessment and evidence templates, written only if no
other rebuild saved one meanwhile. The `change_groups.backfill_projections` job, every 15 minutes, rebuilds missing and
older-policy projections in batches of 200. The `hashes.backfill_configuration_hashes` job, also every 15 minutes,
rewrites digests stored before the hash was keyed (`src/hashes.rs`), 200 at a time, and only those whose unkeyed digest
it reproduces from the stored configuration under the current or the older field policy. Deployment monitoring, which Python also runs here, comes in
phase 5: until then a group that has monitoring sessions is refused rather than projected without them, so the
Rust service is not yet a replacement for the Python worker. The `snapshots.collect` job takes a snapshot as
`SnapshotService.run` does: every organization definition, then every site definition for each site Mist lists, with
read failures kept on the manifest and a lost snapshot's manifest released after 6 hours. `guardian snapshot
--organization <id>` runs one directly, to record the baseline of a fresh database such as the shadow run's. The
`snapshots.schedule_reconciliations` job is the Rust backend's own (`src/reconciliation.rs`): the Python backend stores
each organization's `reconciliation_cron` and judges whether it was kept, but never runs it. Every minute the job
queues one reconciliation snapshot for each verified organization whose first snapshot is complete and whose schedule
(read in UTC) has an occurrence with none queued since. An occurrence missed while the service was down is still run,
once; while another snapshot of the organization is in progress it waits for it. The
`webhooks.retry_pending` sweep is scheduled every minute, as in Celery beat, and the `restores.expire_approvals` job every 5 minutes marks pending
restore approvals past their window expired (`src/approvals.rs`). Two restore janitors run every minute
(`src/restores.rs`): `restores.expire_credentials` fails each planned or queued restore whose delegated Mist credential
lapsed before it ran, and `restores.recover_interrupted` closes each running restore silent for longer than
`RESTORE_WORKER_HEARTBEAT_TIMEOUT_MINUTES` (default 15, at least 5) as a crash inside the executor would: writes in
flight marked unconfirmed, compensation kept available for anything that reached Mist, its organization lease released
and the mandatory failure alert raised, unless its worker wrote progress since it was read. Both sign out a captured
Mist session, best effort. The organization lease itself (one restore writing to an organization at a time, a lapsed
lease taken over by timestamp) is in the same file, for the executor. `src/schedules.rs` lists each beat entry with the
phase that ports it.

`EXTENDED_COVERAGE=true` makes every snapshot also collect the types Python never backed up (design gap C1), kept in
`guardian-core/data/extended_registry.json` so `registry.json` stays Python's export: organization WxLAN tags and
tunnels, EVPN topologies and anti-malware profiles, and site asset filters, tunnels and EVPN topologies. They are
captured, protected, hashed and reconciled like any other type, the catalog links the WLANs, rules, profiles and
settings that name them, and a restore brings a deleted one back before what needs it. Audit events do not refresh
them: Python resolves an audit to its own types, and so does this backend, so they change at the next snapshot. Off,
a snapshot reads exactly what Python reads. Organization user MACs are not included: Mist lists them only through a
search that can return a very large set.

`SIDE_CONTENT=true` makes every snapshot also back up what Mist keeps behind a URL of an object (design gap C2), which
Python drops as read-only fields (`src/side_content.rs`): a map's floorplan, an organization or site WLAN's portal
template and image, a PSK or NAC portal's template and background image, and a device's three photos. Each piece is
kept once per SHA-256 in `side_content_blobs`, and `side_content_captures` records what each slot of each object held
from which instant on, so a restore can pick what an object had at the instant chosen. Mist signs these URLs anew on
each read, so a slot whose URL names the same file, query aside, is not read again. The URL comes from the
organization's configuration, and some of these fields an administrator can type, so a read never carries the Mist
token, goes only to `https` hosts that resolve to public addresses (only those of `SIDE_CONTENT_HOSTS` when set;
behind an HTTPS proxy, a host the local resolver cannot find is left to the proxy, and `SIDE_CONTENT_HOSTS` is the way
to bound it), follows at most three redirects, each checked again, and stops at 10 MB for an image and 1 MB for a template. What
cannot be read is listed in the snapshot's `side_content_errors`, apart from `errors` since the configuration itself
was read, and the slot keeps what it last held. Only snapshots read side content, not audit events. A restore bundle brings
back what each slot held at the instant: all of it for an object recreated, and what differs from the last
snapshot's for one that lives, while a slot filled only since is noted and left. Review lists each piece, which can be
left out on its own, and the plan keeps the steps on its bundle record rather than as actions, which Python reads and
has no kind for. The executor writes them once every action is applied and the restore verified, to where each
object is now (`MistObjects::write_side_content`): an image is uploaded as one multipart file to the slot's endpoint
(`/maps/{id}/image`, `/wlans/{id}/portal_image`, `/devices/{id}/image1`), and a template is put as JSON, under
`portal_template` for a WLAN and as it is for a PSK or NAC portal. A piece Mist refuses, or whose object was not
written, is recorded failed on its step with a warning on the restore, which still completes; a compensation does not
undo side content. These two
collections are this backend's own, so `verify-db` neither checks them nor lists them as unknown.

`DELETION_TRACKING=true` records deletions Python misses, which the dependency-aware restore needs to know what to
recreate (`src/capture.rs`). Deleting an object that the relationship catalog names as a parent
(`guardian-core/data/relationships.json`: a WLAN template takes its WLANs and WxLAN rules, a map its zones and
beacons) tombstones the children whose stored configuration names it, and a deleted site tombstones its objects as
before. A delete audit with no id whose name matches no single object reads its collection from Mist again and
tombstones what is gone from it; a failed read, or no usable service token, tombstones nothing. Each snapshot
tombstones the objects of each type that a complete read no longer returned, with what they take; singletons and
types whose read failed are left alone, and the snapshot's manifest counts them under `deleted_objects` (Python's
stays 0). It stays off while the shadow run compares this backend's history with
Python's, which records none of these.

`src/bundle.rs` is the planner of the dependency-aware restore, which has no Python counterpart: "this object, at
this instant" becomes a bundle in four groups. Required, always written: the target, the deleted objects it requires,
and the children of a deleted parent, each as it was just before the deletion. Recommended, ticked: the live objects
that were assigned to a deleted target when it was deleted, with its id added back (a site to the WLAN templates and
NAC rules that applied to it), and the devices of a deleted site. Optional, unticked: live objects a restored version
requires that changed since. Not restorable: what the registry cannot write, with the reason. A selection becomes
the ordered actions an operation stores, tier by tier (design section 6) with dependencies first; an id that stays
deleted is dropped where it is only assigned and blocks the plan where it is required. A site and its information
(`sites` and `info`) are one Mist object, so a plan that would update both writes it once: a restore of a version wins
over a reference rewrite, the site's is kept otherwise, and two restores that would write different configurations
are refused. `src/api/bundles.rs` serves
it (below), and the routes in `src/api/restore_execution.rs` prepare and execute it.

A device of a deleted site went back to the organization's inventory with it, so it is never created: it is
planned as an update in tier 8, and the executor first assigns it to the recreated site through the inventory
(`PUT /orgs/{org_id}/inventory`, `op: assign`, `no_reassign`) by the MAC address its configuration recorded, then
checks and writes its configuration there. A device an administrator moved to another site since is left there: the
action is skipped, and the restore says why and goes on. A failed assignment stops the run without marking the device
applied, since deleting the recreated site, which the compensation does, releases it again. A device without a
recorded MAC address is not restorable, and restoring a device on its own points at its site.

Mist gives every new site a default WxLAN rule (order -1). When a restore recreates a site, the backed-up default
rule is written over that one, fields it lacks cleared, instead of being created beside it, which left the site with
two (Python has no recreated sites).

A secret Mist masked when it was backed up cannot be replayed, so review lists each one under `secrets_needed` by
object and dotted path (`auth.psk`, `auth_servers.1.secret`), and the administrator types it in the request's
`secrets`. A typed secret replaces only that masked value, is protected in the plan like any secret, and is kept
encrypted for its object and path on the bundle record, so the plan prepared from the draft takes it too. Review
names which secrets were typed, never their values, and a secret typed for a value the plan does not replay masked is
refused.

The restore's writes go through `src/mist_write.rs`, the port of Python's mutation client: create, read, list, update
and delete for every registry type (a site is read, updated and deleted at `/sites/{id}`, since Mist answers 404 under
`/orgs/{org_id}/sites/{id}`, where Python looks for it), Python's retries (GET, PUT and DELETE
on 429, 502, 503, 504 and transport failures, POST only on 429, three attempts, a numeric `Retry-After` honoured up
to 30 s), a write whose outcome Mist did not confirm marked as unknown, and a delegated administrator's Mist session
(cookie, CSRF token, referer) signed out on close. Before anything is written, `src/restore_safety.rs` records the pre-restore safety snapshot (what each target
holds in Mist, protected as stored history is) and refuses a plan whose objects changed since it was reviewed, a
CREATE whose name Mist already holds under another id, and a reversal that would overwrite a later fix; right before
each write it reads the object again and refuses one that moved since the snapshot. A refusal before any write fails
the restore with its reason under `preflight_errors`, on the action it concerns (`error`, `failure_action_order`), and
marks every action skipped, since none ran (Python leaves them pending and names no action). Fingerprints and masked-secret
comparisons are in `guardian-core/src/fingerprint.rs`.

`src/restore_executor.rs` runs a queued plan as Python's executor does. The queued status guards against a
redelivered task; the delegated credential must be unexpired and decrypt for this operation; the run claims the
operation, takes the organization's lease and heartbeats both in the background. Every write to the operation is
conditional on the status this worker last wrote, so a run the janitor closed stops before its next Mist call and is
never closed or announced twice. Each action is checked, marked in flight, written, marked applied, read back and
recorded as a restored version under the identity the next capture looks for (a capture that raced the restore is
folded in beneath it, an older identity that owns the key stops the run for review). A write Mist may have applied
without confirming it stays compensable. Mist merges an update into the object by top-level key, so an update also
sends `null` for every field the live object holds and the restored version does not (fields Mist manages excepted);
otherwise a field added since that version would survive the restore. Success is reported only after
`src/restore_verification.rs` passes: read-after-write on the fields written, a field written as `null` coming back
absent, no current object still naming a replaced id, then a reconciling snapshot
queued and closed monitoring windows reopened for the sites touched. Once the run has claimed the operation, its
credential is cleared and the lease released however it ends.

A plan reaches the executor only through `src/restore_authorization.rs`, the port of Python's restore authorization
and fresh-baseline services. Preparing a plan takes an administrator's own write credential (an API token, or a Mist
sign-in whose session is kept), or, when neither is given, the organization's stored service token, which must then
be able to write (a read-only one asks for the administrator's credential): it refuses while another restore of the organization runs, backs up the live state
of every object the review kept in the plan's bundle with that identity (Python backs up every object in its plan) (a new version only where Mist differs from history; an
object created or deleted since the last backup, or a masked secret in the answer, refuses the backup), then builds
and plans the bundle again over that backup and stores it as a new plan naming the backup. The draft is retired in
the same step, its approval follows the new plan only when the backup left what would be done unchanged, and the
credential is kept on the new plan for `DELEGATED_CREDENTIAL_TTL_MINUTES` (default 15) when it can run; a session
that is not kept is signed out. Executing takes no credential: the plan must be the prepared one, by the
administrator who prepared it, unchanged since review, approved where policy needs it and free of masked secrets.
It is reserved in one conditional update and queued as a `restores.execute` job, run once and never retried; a
reservation the queue refused is released. Python prepares any plan with its own planner; here only a plan built
from a bundle can be prepared, and any other is refused with a message saying so.

A restore that failed after writing offers a compensating plan (`src/restore_compensation.rs`). It inverts every
write that reached Mist, or may have, newest first, from the pre-restore safety snapshot: a created object is
deleted, an update is put back to what the snapshot saw, and a deleted object is created again. Each reversal may
only replace what the restore wrote (its hash, which leaves out the fields Mist computes from other objects, so far a
site group's `site_ids`: a site the same restore assigned to a group it recreated is not drift; Python counts it),
takes a masked secret from the stored version only when that version
is otherwise the object the snapshot recorded, and is held to the payload the executor sent when Mist accepted a write
but it was never read back. A create Mist never confirmed has no id to target, so it becomes a warning for a person
to check by hand. Asking again returns the compensation still awaiting review; one queued or running refuses; a
planned one whose actions changed is retired with its approval; and reversals an earlier compensation completed are
left out. The compensation is reviewed, approved and reserved like any plan, with a fresh administrator credential
given at execution, or the stored service token when it can write and none is given.

Phase 5 replaces Python's post-change outage detection with the redesign in the outage detection analysis: each change
is evaluated once, against only the signals it can move. Its first piece, `guardian-core/src/change_scope.rs`, maps a
change group's objects and the paths their diff touched to what each can affect: WLAN access (authorization and
association classifiers), WLAN network (DHCP, ARP, DNS), a removed, disabled or renamed WLAN, radio, switch ports,
routing, WAN, an access point's own DNS resolver (watched through `ap-health`), or a template assignment that carries any of these at lower confidence. Each item names the device
families it reaches, the SLE metrics and classifier fragments to watch, the device and client events that are hard
evidence on their own, the changed ports, port profiles and bands, and whether a drop is the intended effect: clients
leaving a removed SSID, or what was behind a port the administrator disabled. A path the table does not map is watched
for hard evidence only (a failed or reverted push, a device going offline), and objects Mist never pushes to a device,
such as NAC rules and PSKs, are not monitored.

`guardian-core/src/outage_verdict.rs` grades a change from its scope and what was measured. Each watched signal
compares equal windows before and after the push, skipping five minutes of settling, with degraded samples over total
samples rather than a mean of percentages. It then goes through the tests that each remove one source of false
positives. Both sides need enough samples. The degraded rate must rise at least five points and exceed the higher of
the pre-change rate and the previous days’ same-hour mean by more than three historical standard deviations.
The remaining tests require two degraded checks ten minutes apart, an onset within fifteen minutes and not before the
push, untouched peers that do not share the rise, a failing classifier the change can explain, and no other change in
the window. A signal that passes all of them is likely; one held back by an inconclusive test is possibly related; a
drop the peers share, that was already there, or that another classifier explains is unrelated. Hard evidence on a
device that received the change, or client failures on the changed WLAN that at least tripled, make the change likely
at once. An intended effect is reported as such, and a change that reaches no device is not monitored. Every signal
keeps the list of tests it passed, failed or could not measure, so the reason is always visible. The thresholds are
starting values, to be calibrated by replaying stored measurements.

`src/outage_reads.rs` and `src/outage_collection.rs` gather what the verdict judges, with reads at the site rather than
on every device. Each ten-minute WLAN slice is fetched once per site, metric and check. Changed SSIDs have
separate readings and share a control group of untouched WLANs. If all WLANs changed, the control is unmeasured.
An access point change compares the APs that received the change with the others. A switch or gateway change reads each device that received it
and takes the site minus those devices as the control group; past ten devices it reads the whole site and claims no
control group. The windows are equal, at most an hour on each side and a whole number of slices, and the normal band
is the same window on each of the three previous days. WLAN and AP splits use site-wide classifiers.
The collector skips unsupported metrics and intentional effects such as disabling every changed port.
A read failure blocks a clean verdict even when another signal is quiet. Stronger evidence still takes priority.

`OUTAGE_DETECTION=true` runs that detection for each change (`src/outage_evaluation.rs`). Every five minutes a sweep
opens one evaluation per site a recent change reached: the sites it named, and those of the device events that carry
its audit id. Each evaluation is checked every fifteen minutes, from fifteen minutes after the push until the hour
after it has settled. A check rebuilds the change's scope at the site from the object versions before and after it,
takes the devices that received it and the time they applied it from its device events (the first configured event,
else the first event, else the change itself), adds failed or reverted pushes and the outages the reached devices
report after the push, counts the other changes at the site meanwhile, then collects the measurements and grades them,
keeping the previous check's verdict for the persistence test. The latest scope, devices and verdict are kept in
`outage_evaluations`, a collection Python neither creates nor reads, with whether the change was ever flagged likely or
possibly and when it recovered. A later inconclusive check (`not_enough_data` or `not_monitored`) leaves the
flag unchanged. An open flag becomes `unresolved` when the last check fails or ends without conclusive evidence.
An ongoing site takes precedence over an unresolved site. Recovery requires every flagged site to clear.
The separate gauge `guardian_impact_unresolved` counts these sites by their peak grade. The monitoring window
stays the same. A check that cannot run,
such as one whose service token cannot be read, records why and is tried again, and an evaluation whose devices never
apply the change ends after six hours. Python's monitoring is unchanged either way. A check sees only what had been
received by its instant.

`guardian outage-replay --since <RFC 3339> [--db <python database>]` replays that detection over past changes to
calibrate its thresholds (`src/outage_replay.rs`). Python stores the same change groups, object versions and device
events, so it can read Python's own database. For each change and site it runs the checks at the instants the job
would have, each seeing only what had been received by then, reads the SLEs Mist still keeps for those instants, and
grades them; each row also carries the worst severity of Python's monitoring sessions for the same change and site,
and the report counts the new grades against Python's verdicts. It writes nothing: the token is decrypted without
re-sealing it and Mist is only read. `--cache <file>` keeps the measurements, so `--thresholds <file>` (a JSON object
whose missing fields keep their defaults) can try other values without reading Mist again; `--json` writes the full
report.

When the database also contains operator feedback, the replay scores the default and candidate thresholds on
the same measurements. Each change contributes at most one answer, even after recovery or across several sites.
Conflicting votes, unreviewed changes and inconclusive readings are reported separately. These counts describe the
reviewed sample only. Validate candidates on a separate, later window before changing defaults. Cache misses
can still query Mist. Keep cache files private and separate for each source database.

The outage routes (`src/api/outages.rs`) read those evaluations; Python has no equivalent.
`GET /organizations/{id}/outages` lists one row per change, never per device, newest first: what changed, who and
when, the most alarming of its sites' latest grades, whether it is ongoing, unresolved or recovered (since its
last site cleared), how many sites, affected sites and devices, and one sentence of reason. By default it shows only
the changes flagged likely or possibly in the last 7 days, recovered ones included (`grade=all`, a single grade or
`pending`, `range=24h|7d|30d`, `skip`, `limit`). `GET .../outages/{change_group_id}` adds each site's verdict with its
signals and the tests behind them (passed, failed or not measured), the device and client evidence, intended effects,
the scope with the object each item came from, and the other changes at those sites from an hour before the push to
the latest check. Operators answer "related" or "not related" with `PUT .../outages/{change_group_id}/feedback`
(`DELETE` withdraws it), kept in `outage_feedback` with the grade the change had then; each row counts the answers,
and the list sums them per grade over its window. For `all` and `attention`, MongoDB groups evaluations and orders
the changes before the server loads site evidence for the requested page. Other grades use bounded batches to
preserve the multi-site verdict.

To benchmark the list with synthetic changes, set `GUARDIAN_TEST_MONGODB_URL` to a disposable database server.
The test recreates the `guardian_outage_routes_list_bench` test database. From `backend-rs`, run

```sh
BENCH_GROUPS=500 cargo test --locked -p guardian-server --test outage_routes impact_list_benchmark -- --ignored --nocapture
```

Each change reaches two sites and every fifth change is flagged. One warm-up precedes ten reads of ten rows per
filter. Compare the same build profile, machine and database version. Process memory and CPU measurements include
fixture setup when running the test executable under a resource monitor.

Guardian AI (phase 7) calls an OpenAI-compatible provider. `src/ai_provider.rs` (`integrations/ai_provider.py`)
sends chat completions at temperature 0 with a token bound, optionally asking for a JSON object or a named JSON
schema, reads at most 1 MiB of answer, lists the provider's models, and words every failure as Python does: a refused
key, a missing model, rate limiting, a server error, an unusable envelope, a timeout. `src/ai_settings.rs` decrypts
the saved provider (a key sealed by the older impact settings still opens), and runs the connection check and the
structured-output probe: it asks for Guardian's action schema (`guardian_core::agent_schema`, the same text and
verdicts as Python's `jsonschema`), then for any JSON object, and keeps the first mode whose answer validates, bound
to the endpoint, model and schema version. Every outbound request is audited in `ai_request_audits`, never with its
prompt.

AI assistance on a comparison (`services/ai_assist.py`) sends only the redacted structured diff. `guardian_core::
ai_evidence` builds the evidence package (the counts, every section, and up to 120 changes, notable ones first, a
secret's values replaced by `redacted`), refuses one that still names the encrypted or fingerprint marker, and reads
the provider's answer into a summary and its intent and flag cards. The prompts are byte for byte Python's, checked
against Python's own output for 600 diffs and 1,500 answers. `src/ai_assist.rs` keeps a summary for fifteen minutes
per comparison and configured model, 128 at most, as Python keeps them in its process, so each Rust process has its
own; a follow-up question is never reused.

Guardian, the per-change investigation (phase 7), starts from a pure core in `guardian_core::guardian`, ported from
`guardian/contracts.py`, `change.py` and `evidence.py`. `contracts` holds the severity bands and every contract, with
Python's field order and the same invariants. `change` turns an audit's changed object versions into atoms, one per
top-level attribute with the paths the diff walker found, each object compared under its own type's ignored fields,
and a masked view of them bounded to 6 KB. `evidence` assigns E-ids at reservation and refuses evidence above its
source's item and aggregate budgets. Budgets count bytes as `pydantic_core.to_json` writes them
(`pyjson::pydantic_json`), so a view cut at a budget is cut at the same item in both backends.
`ledger` (`guardian/ledger.py`) places every atom on every applicable target (the device of a device object, else
every device with an audit-linked trigger), numbers every obligation once, resolves each row as claimed, excluded or
uncovered under the one targeting rule, and evaluates coverage over the whole ledger; its views are bounded like the
change view. `deployment` (`guardian/deployment.py`) resolves the change time and the expected devices from device
events, pairs each device's configuration outcomes with this audit's trigger at the provider's one-second precision,
and records the one deployment evidence item the conclusion cites.
`outage` has no Python equivalent: Python answers the plug-ins' monitoring obligations by replaying each device's
monitoring session, which this backend does not port, so Guardian reads the per-change outage evaluations instead. A
monitoring obligation is answered at its device's site: a signal of its metric (or the metric's other spelling) with
enough traffic satisfies it, too little traffic is left to its empty policy, and an unreadable signal, an unwatched
metric, an evaluation still active, without a verdict, updated after the attempt's `as_of`, or missing leave it
unsatisfied with the reason. Every evaluation of the audit sets severity, whether or not a plug-in reaches its site:
`likely` is critical and `possibly` warning, the peak keeps the worst grade any check flagged, and only devices a
verdict names through their own device events are impacted. Each site is one evidence item within the 18 KB monitoring
budget, worst first, the rest counted in one digest. A signal's verdict now keeps why it could not be read.
`reader` (`guardian/reader.py`) is an attempt's only way to Mist, through injected transports. It discovers the MCP
catalogue once and keeps only the frozen allowlist (`mcp_allowlist`), read-only, with a local JSON Schema that the
same draft 2020-12 rules accept, and validates every call against it, reporting the first error Python's
`jsonschema` reports. It refuses credentials, paging, another organization, a site outside the authority, nested
scope filters and any time range other than the attempt's fixed before, after or combined window, then bounds,
redacts and shrinks each result (`payloads`) before it is recorded as evidence. Rule reads are the plug-ins' bounded
REST reads, each counted against the plug-in's allowance and filtered to the authorized sites. Phase deadlines bound
every external call.
The Reader's two transports live in the server. `src/mist_mcp.rs` (`integrations/mist_mcp.py`) speaks MCP over
Streamable HTTP to the Mist MCP endpoint: it opens a session with `initialize`, keeps the session id and protocol
version the server returns, reads a JSON or event-stream answer up to its wire bound and matches the event by its
JSON-RPC id, and bounds each exchange in wall-clock time too, so a stream of heartbeats cannot outlive a phase
deadline. `src/mist_rules.rs` (`MistRuleTransport`) makes the plug-ins' reads with the organization's token, bounded
while the body streams; a refused status reads as httpx's error, because that text becomes the evidence's detail,
while other failures are named in words of this backend's own.
The rule plug-ins (`guardian/plugins/`) turn a change into the obligations each can answer, read what they need
through the Reader alone, and report statuses, findings and impacted devices. `base` runs them in id order and isolates
each phase of each plug-in: a plug-in that fails, plans an item it does not own, claims a path its atom never changed,
cites evidence it did not collect or reports a device its evidence does not name becomes one bounded gap, and every
other plug-in still runs. `dns` plans monitoring observations only, from the verified DNS attribute record, and reads
nothing. `wlan_removal` compares a deleted or disabled site WLAN's client sessions before and after the change, and
counts a client connected before it and gone after it as a possible disruption, never an access-point failure.
`wlan_auth` compares the same clients' authentication outcomes, with a later success as recovery, same-second
contradictions unresolved and no attempt at all `not_exercised`. `switch_port` resolves one concrete changed port of a
known switch, needs a prior up event for a link loss and measured power in the five minutes before the change for a
PoE loss, and reads the organization's own access points for one whose LLDP names that port only when there is a loss
to qualify.
The agent (`guardian/agent.rs`) is one bounded conversation through the Reader: at most ten model turns and seven MCP
calls, one JSON action per turn, and only a report while three or fewer turns remain. Each turn's prompt is rebuilt
from the attempt's own state within one 96 KB cap (Python's system prompt byte for byte, the tool catalogue, the change
view, the deterministic conclusion, the evidence and the previous turn's feedback), withholding MCP payloads and then
rule payloads, oldest first, when it would not fit. A report is accepted only when its severities are ordered, every
citation exists, collected something and was shown that turn, `none` rests on complete coverage, the severity claims
rest on cited service-health evidence and every impacted device is named by the evidence it cites; an accepted report
is redacted and trimmed to its byte budget, keeping one service-health citation for its bands. A provider failure, the
deadline or ten turns without a report end as a conclusion that did not conclude, never as a failed attempt. A
rejected answer is told why on the next turn in Python's words, and an action Python's `jsonschema` refuses is located
as `best_match` locates it.
Composition (`guardian/composition.rs`) turns one attempt's stored conclusions into its verdict in the spec's order:
coverage sets the base, the deterministic sources and the per-device rows set a floor from warning and critical alone,
an accepted agent report adds its bands only when it cites service-health evidence, and confidence rises to medium
only when that report concurs with the published peak. The devices at warning or above are listed worst first within
their budget, a device no row identifies is counted as a gap, and the gaps of every source are kept under its name,
deduplicated and bounded. The per-device rows come from the outage phase rather than Python's monitoring replay: every
expected device starts at `none` and takes the severity of each outage verdict that names it, its current capped by
its site's. The report (`guardian/report.rs`) is the read-only view of one attempt, with Python's sections, rows and
explanations, except that its `sites` section, the outage sites the run recorded as evidence and how many sites a
digest counted, replaces Python's per-device monitoring section.
The investigation repository (`guardian/repository.rs`, `guardian/repository.py`) builds every conditional write of the
lifecycle and the tenant-scoped reads: root creation, the due query, leases that repeat the early and final windows
on server time (`$$NOW`), commits that consume one attempt, fenced publication, recovery of expired claims, exhaustion
after two failed final attempts, and run finalization that never touches a terminal run. Every assigned value is a
`$literal`, and integers are written at the width Python's driver uses.
The tick (`src/guardian_service.rs`, `GuardianService` in `services/guardian.py`) is the `guardian.poll_due` job,
every minute while `GUARDIAN_ENABLED` is on (Python runs it at the end of `monitoring.poll_active`). It takes the 20
longest-waiting due roots and, for each on its own, recovers an expired claim (an uncommitted one is cleared; a
committed one gets its run inserted or marked abandoned, or its finished run published), completes a root whose two
final attempts failed with the last one's reason, or decides what is due. That decision
(`guardian_core::guardian::trigger`) reads the change's outage evaluations in place of Python's monitoring sessions:
an early run is due within 45 minutes of the change once an evaluation flagged it likely or possibly at or after it,
and a final run from 60 minutes once no evaluation is still active, or from 120 minutes regardless, final first. A
due root is leased, its evaluations read again under the lease, one attempt committed and a running run inserted;
the attempt itself runs behind `guardian_attempt::AttemptRunner` (step 7.10b), and its outcome is validated against
the contracts, stored with Python's reasons (a run above 256,000 BSON bytes or failing validation is stored failed)
and published behind a fence built from the run. Until an attempt runner is wired in, `serve` creates roots but does
not schedule the tick. Webhook processing creates the audit's root, once, when Guardian is on and the audit changed
something not excluded from impact validation, at the audit's time (else the receipt's, with the anchor marked
unknown), with the organization's monitoring retention pinned. `guardian.maintain_retention`
(`src/guardian_retention.rs`), hourly as in Celery beat, deletes up to 100 roots and 100 runs of deleted
organizations at a time, a day after they were written. Python sends no notification when Guardian publishes, and
neither does this.

The investigation is read through `src/guardian_reads.rs` (`services/guardian_reads.py`) and served, whatever
`GUARDIAN_ENABLED` says, as in Python, at `GET .../change-groups/{change_group_id}/guardian` (the root, the runs it
publishes with their reports rendered on read, every attempt, and how many stored runs could not be read) and
`.../guardian/runs/{run_id}` (one full run, published or not, only through the change group whose investigation owns
it). `guardian/reads.rs` reads a stored root or run as Python's models load it, every constraint and cross-field rule
included, so a document Python cannot load is counted or answers 404 here too; it also holds the response shapes of
`schemas/guardian.py`. The batched summaries of the same file (status, published result, and on request the published
run's device rows, `unavailable` when a read fails) are shown, as in Python, only while `GUARDIAN_ENABLED` is on:
each change list row and the change detail carry their audit's `guardian` summary unless the change is excluded from
impact validation or the view is in the past, and the overview buckets its returned rows into `guardian_feed_counts`,
left out when no row carries a projection. Python also shows them on site impact, whose per-device monitoring pages
this backend does not port. The API test compares both routes with Python's answers except the report's device
section, which this backend replaces with `sites`, and the summaries with Guardian on and off.

Post-change monitoring (phase 5) reads what Mist measures through two read-only clients. `src/mist_sle.rs`
(`integrations/mist_sle.py`) reads a site's or a device's SLE success rates over a window: it first discovers which of
the family's metrics the scope supports and has enabled, under either spelling Mist advertises, then reads each one's
buckets. A bucket with no sampled traffic is a gap rather than a 100% success, a malformed answer is an error rather
than a quiet site, and a baseline can anchor its value on the final hour while keeping the whole day as its trend; a
measured 0% stays an outage, and only an unsampled tail widens back to the window. `src/mist_telemetry.rs`
(`integrations/mist_telemetry.py`) takes a bounded snapshot of one device: its stats record, radios, WLANs and clients
for an access point; ports, BGP, OSPF and wired clients or tunnels and VPN peers for a switch or gateway. Only
allowlisted scalar fields are kept. A source that fails, or that a cursor would take to another host or path, or
that could not be read completely within five pages, is an error rather than an empty list, so a comparison never
reads it as removed. Error texts carry the HTTP status and the path, never the provider's body. Python records the
sources it read and their errors in the order its concurrent reads finish; here they follow reading order.

`src/monitoring.rs` (`MonitoringEventService` in `services/monitoring.py`) turns device events into monitoring
sessions. A change event such as `AP_CONFIG_CHANGED_BY_USER` opens a session for that device: it takes an SLE baseline
over the previous day, anchored on its final hour, and a device snapshot, then watches for an hour. A second change
while one is open joins it with its own device comparison, and a warning that the SLE readings and incidents then span
both changes. The `*_CONFIGURED` event that follows records when the device applied the change and schedules its
comparison five minutes later; one that arrives with no session open still opens one, with a warning that the change
event itself was missed and the baseline may already include its effects. Incidents such as a disconnect or a failed
configuration raise the session's severity and resolve when the matching recovery event arrives. A failure before the
device applied the change, or a revert, ends the session. The same receipt handled twice changes nothing. Nothing
calls it yet: wiring it into webhook processing waits on the verdicts and rollups that later phase 5 steps build.

## MCP

`POST /mcp` is a Model Context Protocol server over Streamable HTTP, so that an AI client can ask what changed,
what a change broke and what a configuration looked like. It is read-only by construction: a tool is a path
template and its query parameters over one of the API's own `GET` routes, called in-process as a viewer, and no
other method is ever sent. Routes that need the operator role (restores) are not offered.

- **Sign-in**: `Authorization: Bearer mcg_…`, a token an administrator created under Settings, AI clients. The
  token stops working when it expires, is revoked, or when the administrator who created it is deactivated or
  loses the role. A browser `Origin` other than the application's own is refused with 403.
- **Scope**: a token limited to some organizations is refused the others, and `list_organizations` shows only its
  own.
- **Protocol**: both eras on the one path. A request whose `_meta` carries
  `io.modelcontextprotocol/protocolVersion` is served under revision 2026-07-28: no handshake, `server/discover`,
  the `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers checked against the body (400, `-32020`), an
  unsupported version answered with `-32022` and the supported list, an unknown method with 404. An `initialize`
  request selects 2025-11-25, 2025-06-18 or 2025-03-26, served without a session because no tool keeps state.
  `GET` and `DELETE` answer 405. Every answer is a single JSON object, never a stream.
- **Tools** (15): `list_organizations`, `get_overview`, `list_changes`, `get_change`, `list_impact`, `get_impact`,
  `get_investigation`, `search`, `list_objects`, `get_object`, `list_object_versions`, `compare_versions`,
  `get_object_at`, `list_backups`, `list_config_findings`. Identifiers must be object ids; unknown arguments are refused. What the API
  refuses (a 404, a 422) comes back as the tool's error text, for the model to correct.
- **Limits**: 120 tool calls a minute per token, counted per process; an answer longer than 200,000 bytes is cut
  with a note that says so.

## Configuration checks

`guardian-core/src/policy.rs` holds the rules: each reads one object of one registry type (`wlans`, `settings`,
`webhooks`) and passes or says what it found. A rule reads only fields the Mist API documents, takes a missing field
as its documented default, leaves alone an object that is switched off, and never reads a secret's value (a sealed
secret counts as set). `CATALOG_VERSION` is bumped when a rule is added or reads differently.

`policy.evaluate` (every five minutes, and `POST …/policy/evaluate`) brings `policy_findings` in line for each
organization that is not disabled. It is skipped when the newest stored version and the catalog are the ones it last
saw, and runs at least hourly regardless.

- **Findings** are unique per organization, rule and object. One that is gone (fixed, object deleted, rule switched
  off) is resolved and kept; one that comes back is reopened as new, without the acceptance it had.
- **Baseline.** Findings opened by an organization's first evaluation, by a rule being switched on, or by an
  evaluation after the catalog changed are marked `baseline` and not announced: nobody just caused them.
- **Announcements.** Otherwise the findings of warning or critical severity that one evaluation opens make one
  notification of kind `policy` (critical if any is), naming the rule, the object and the actor of the version that
  has the finding, with the Checks page as its target. Notes are never announced.
- **Choices** live in `policy_states`: the rules an organization switched off, and where its evaluation stands.
  Switching a rule evaluates at once, quietly. Both collections are this backend's own.

## Alerts

Notifications reach people outside the application through alert channels (Settings, Alerts):

- **What is announced.** Besides restores and approvals, which Python already announced, `alerts.watch` turns the
  Overview's safety net into notifications every five minutes: a failed, incomplete or stale backup, a webhook with a
  bad signature, a failed or overdue reconciliation, a service token that
  failed its check. Each is announced once per cause (the snapshot, the run, the token check). With
  `OUTAGE_DETECTION` on, the outage evaluation announces a change the first time a site flags it, again if it rises
  from possibly to likely, and once when it recovers (kind `impact`).
- **Where it goes.** `alerts.dispatch` (every 30 seconds) gives each organization-wide notification of the last
  fifteen minutes one delivery per matching channel (`alert_deliveries`, unique per notification and channel) and
  queues `alerts.deliver`, which sends email through the configured mail server, a Slack Incoming Webhook message, a
  Teams Workflows Adaptive Card, or a JSON POST. A webhook channel with a signing secret adds
  `X-Config-Guardian-Timestamp` and `X-Config-Guardian-Signature: sha256=<HMAC-SHA256 of "<timestamp>.<body>">`.
  Network errors, 429 and 5xx are retried up to six attempts with the queue's backoff; other answers fail the delivery
  at once. Links point at `PUBLIC_BASE_URL`; without it alerts carry none.
- **Safety.** Channel URLs and secrets are sealed with `CREDENTIAL_ENCRYPTION_KEY` and never returned. Production
  refuses `http` URLs. Requests do not follow redirects and time out after ten seconds.

## Git mirror

`git_mirror.sync` (every five minutes, and `POST …/git-mirror/sync`) pushes each enabled mirror: the organization's
objects as files in a Git repository, one commit per Mist change. The image has no `git` and links no C library, so
the push is written here: `guardian-core/src/git.rs` builds blobs, trees and commits, packs them undeltified
(version 2, zlib) and speaks the smart HTTP `git-receive-pack` exchange with `report-status`. `tests/git_real.rs`
pushes through the real `git receive-pack` and checks the result with `git fsck --strict`; `tests/git_mirror.rs` runs
the whole job against MongoDB and a local Git server.

- **Files.** `org/<type>/<name>.<id8>.json` and `sites/<site>.<id8>/<type>/<name>.<id8>.json`, where `<id8>` is the
  first eight characters of the Mist id, so that two objects of one name stay apart and a rename moves the file.
  Names are reduced to characters safe in a path. The content is the stored configuration through
  `redact_configuration` (secrets as `********`), keys sorted, pretty-printed.
- **Commits.** The first push, and any push that finds the branch somewhere other than the last commit pushed, is
  one commit of everything on top of whatever the branch holds (never a forced update). Otherwise the versions
  stored since are grouped by audit id (or by snapshot for those a backup or a reconciliation found), in the order
  observed, one commit each: author from the version's actor, author date the time observed, committer Mist Config
  Guardian. A group that changes no file (a secret alone) makes no commit. A last commit moves the files of renamed
  objects and removes those of objects that are gone.
- **State.** `git_mirrors` holds one mirror per organization (URL, branch, username, sealed token, last commit,
  last error, a lease so that two pods do not push at once). `git_mirror_files` holds, per object, its path, blob id
  and the version mirrored; a deleted object keeps a row with no path so that its history is not replayed. Both are
  this backend's own collections. The files are saved after the push and the last commit after the files: a crash
  between them makes the next push a full one, never a wrong incremental one.
- **Safety.** HTTP basic authentication over the URL the administrator gave; production refuses `http`. Redirects
  are not followed, because one would turn the push into a `GET` and could carry the token to another host. The
  branch name is checked against Git's rules before it is written into a ref line. Errors shown and stored never
  contain the token. A failure raises one notification a day (`git-mirror:failed:<date>`), which alert channels
  carry.

## Change freezes

This backend's own (`crates/guardian-server/src/freeze.rs`, collection `freeze_windows`). An administrator declares
a period during which nothing should change, for some organizations or for all of them. Nothing is enforced: Guardian
is not in the path between an administrator and Mist.

- **`freeze.watch`** runs every minute over the freezes that are running or ended less than a day ago. For each it
  reads the change groups Guardian recorded since it last looked (`checked_through`, by the group's `created_at`, so
  a webhook that arrives late is not missed), leaving the newest 30 seconds for capture to finish, and keeps those
  made inside the freeze (`occurred_at`, else `created_at`) in an organization it covers.
- **A change counts once it has captured objects.** An audit event that touches nothing Guardian backs up is not a
  configuration change. A change seen without objects is kept in `pending` and looked at again for 15 minutes.
- **One critical notification per change** (kind `freeze`, target `changes` with the change group), deduplicated on
  the freeze and the group. More than three changes from one read of one organization make a single notification
  that opens the change list. Restores made through Guardian and changes found by reconciliation are worded as such.
- **A freeze created after its start** has `checked_through` set to the creation time: earlier changes are counted in
  the list, not announced.
- `guardian_change_freeze_active{organization}` in `/metrics`.

## The shadow run

Before the cutover the Rust service ran beside the Python backend on a database of its own, fed by a second webhook
(`guardian shadow-seed` and `shadow-compare`, `src/shadow.rs`), and `guardian gate-accounts` and `gate-compare`
(`src/gate.rs`) checked that existing accounts sign in and that both APIs answer alike. Those commands remain; their
deployment manifests were removed with the shadow deployment.

## The compatibility gate

```sh
MONGODB_URL=... MONGODB_DB_NAME=... CREDENTIAL_ENCRYPTION_KEY=... ./target/release/guardian verify-db [--limit N] [--json report.json]
```

It writes nothing. It checks that every document of every collection reads into its Rust type and back without
losing or changing a field, that every declared index exists, that every stored credential and protected value
decrypts, that every stored configuration hash recomputes, and that every webhook receipt decrypts, hashes and
re-serializes identically and carries the event id, audit id and deployment signal ingestion derives from it. It exits 2 when the gate fails. The report prints counts and field paths, never values.

## Compatibility contracts

These are the details where an ordinary Rust implementation would differ from Python and silently break stored data.
Each one has a test.

- `json.dumps` with `ensure_ascii`: DEL (0x7f) is escaped, characters outside the BMP become surrogate pairs.
- Floats are written as Python's `repr`: ryu digits (ties to even), scientific notation below 1e-4 and from 1e16,
  written `1e-05` and `1e+16`. `serde_json` needs `float_roundtrip`.
- PyMongo writes an `int` as Int32 when it fits, otherwise Int64. Pydantic writes `None` as null. Beanie stores UUIDs
  as BSON Binary subtype 4. Legacy `cloud_region` values `global` and `europe` read as `global_01` and `emea_01`.
- Vault: key SHA-256(`CREDENTIAL_ENCRYPTION_KEY`), AAD `mist-config-guardian:{context}:v1`, stored as `v1:` and
  urlsafe base64. Legacy contexts are tried where Python tries them.

Authenticator codes are pyotp's (six digits, 30 seconds, SHA-1, one step either side), each accepted once by recording
its time step on the account; recovery codes are stored as the SHA-256 of their normalized form and removed by the
database as they are used. Secrets are sealed with the credential vault under Python's `totp-secret` context. The QR
code is drawn as segno draws it, one path of runs; its modules can differ from segno's (another encoder may choose
another mask), so the comparison checks it is an SVG and a unit test scans it back to the provisioning URI.

Passkey ceremonies follow py_webauthn 3.0 check by check (`api/webauthn.rs`): the same options, the challenge held in
`webauthn_challenges` and taken once, the client data, the authenticator data and its backup flags, the sign count,
and EdDSA, ES256 and RS256 keys stored as py_webauthn stored them, so passkeys registered under Python keep working.
The comparison registers and signs in with a software authenticator built the same way on both sides (`passkey`
steps): each key type, `none`, self and certificate `packed` and `fido-u2f` attestations, and tampered, replayed,
misdirected and unverified ones.

Invitations are mailed as Python mails them (`api/mail.rs`): the stored SMTP settings, re-checked on every send and
their password unsealed under the `smtp-password` context; the same message, its activation link carrying the token
in the URL fragment; one connection per message; and the same outcome for each phase. The token is withheld from the
response only once the server accepted the message. What an administrator reads about a failure keeps Python's
wording, server replies included (`The server refused the message: {'ann@example.net': (550, b'5.1.1 ...')}`). The
comparison runs a scripted mail server on both sides that refuses at each step, drops the connection after the
message, or is not there at all, and records every message it receives, decoded.

A profile's time zone must be one Python's `zoneinfo.available_timezones()` lists. The names come from the `tzdata`
package the Python backend's lock file pinned, exported to `crates/guardian-server/data/timezones.txt` before that
backend was removed. As in Python, an email
change is not delivered by mail (`delivery: "not_implemented"`): outside production its confirmation token is in the
response.
- Configuration hashes are taken over plaintext, so protected values are revealed first. Restored versions hash
  Mist's read-back, masks included, so a mismatch there is expected and tolerated by the gate.
- Webhook events are merged as `{**delivery, **event}`, keys keeping their first position, before they are hashed.
  Python's `$` matches before a trailing newline, and an audit message is matched with that rule.
- `json.loads` reads `-0` as the integer 0 and serde_json as the float -0.0, which writes back differently and
  changes a digest; `pyjson::loads` reads it as 0. Every JSON body from Mist goes through it.
- Configurations are compared as Python compares the dicts: `1 == 1.0 == True`, an integer equals a float only
  exactly, and a top-level field missing on one side equals `null` when changed fields are listed. A configuration
  that compares equal but hashes differently (`1` became `1.0`) is unchanged: its stored digest is rewritten, and no
  version is added.
- `processing_error` keeps Python's `"{exception class}: {message}"` wording, including the messages
  `datetime.fromtimestamp` raises for an event time past year 9999.
- Known gaps against Python's `json.loads`, none seen in 657,702 real receipts: Rust refuses `NaN` and `Infinity`
  literals, lone surrogate escapes and UTF-16 or UTF-32 bodies, and reads integers beyond 64 bits as floats.
  An invalid organization id in the webhook path is refused with 422 and a plain message, not FastAPI's
  validation list.

## The API

The routes ported so far (`crates/guardian-server/src/api/`):

| Route | Python |
| --- | --- |
| `GET`/`POST /auth/bootstrap` | the first administrator |
| `POST /auth/login` | password sign-in: a session, or a second-factor challenge for an account with an authenticator |
| `POST /auth/logout`, `GET /auth/me` | sign-out and the signed-in account |
| `POST /auth/login/mfa` | completing a challenged sign-in with an authenticator or recovery code |
| `POST /auth/login/mist` | signing in with a Mist account: Mist's own login, multi-factor code included, then the application account with the same email (and its authenticator, if it has one); the Mist session is always signed out |
| `GET`/`PATCH /account/profile` | the signed-in account's editable profile: display name, time zone, clock, landing page |
| `POST`/`DELETE /account/email-change`, `POST /account/email-change/confirm` | changing the email address, after the password, with a confirmation token returned outside production |
| `POST /account/password` | a new password, after the current one and a fresh step-up, signing every other session out |
| `GET /account/sessions`, `POST /account/sessions/revoke-others`, `DELETE /account/sessions/{session_id}` | the account's live sessions, and signing them out |
| `GET`/`POST /users`, `PATCH /users/{user_id}` | user administration: listing and searching, inviting, renaming and changing roles within the last-administrator rules |
| `POST /users/{user_id}/resend-invitation`, `/deactivate`, `/activate` | a fresh invitation (or a revoked one reopened), deactivation that signs out and removes passkeys, reactivation |
| `POST /users/accept-invitation` | an invitee choosing their first password, with the invitation token as the credential |
| `POST /account/totp/enroll`, `POST /account/totp/confirm` | authenticator enrollment, after the password, and its recovery codes |
| `POST /account/mfa/step-up` | renewing a session's step-up with a code |
| `DELETE /account/totp`, `POST /account/totp/recovery-codes` | removing the authenticator or replacing its recovery codes, after a fresh step-up and the password |
| `POST /auth/passkey/options`, `POST /auth/passkey/verify` | passwordless sign-in with a passkey |
| `GET`/`POST /account/passkeys`, `POST /account/passkeys/options` | the account's passkeys, and registering one after the password and a fresh step-up |
| `PATCH`/`DELETE /account/passkeys/{credential_id}` | renaming a passkey, or removing it after the password |
| `GET`/`PUT /ai/settings`, `GET /ai/status` | the AI provider (address, model, key replaced or cleared, response bound, automatic summaries) for administrators, and whether AI is on for every role |
| `POST /ai/settings/test`, `GET`/`POST /ai/models` | checking the saved provider (recorded, with its structured-output probe) or an unsaved draft (recorded only in the audit), and listing either one's models |
| `POST /ai/diff-summary`, `POST /ai/diff-followup` | a summary of one comparison, reused for fifteen minutes unless regenerated, and one question answered against it, both from the redacted evidence only |
| `GET`/`PUT /settings/impact-ai` | the AI impact provider: address, model, and its API key replaced or cleared, sealed for its own context |
| `GET`/`PUT /settings/smtp`, `POST /settings/smtp/test` | the mail server, refused when it cannot deliver safely, and a connection test that sends nothing |
| `GET`/`POST /organizations`, `GET`/`PATCH /organizations/{organization_id}` | managed organizations: onboarding with a token Mist vouches for (exactly one organization, a read-only role or one that can write), listing, and renaming, schedule and retention |
| `PUT /organizations/{organization_id}/service-token`, `POST .../verify` | replacing the token after Mist verifies it for the same organization, and re-verifying the stored one, recording the verdict unless the token changed meanwhile (a legacy-sealed token is resealed when read) |
| `POST /organizations/{organization_id}/webhook-secret/rotate` | a new webhook signing secret, sealed for that organization and shown once |
| `GET /organizations/{organization_id}/notifications`, `/unread-count` | the notification feed as one member sees it, newest first, and the unread badge |
| `POST /organizations/{organization_id}/notifications/read-all`, `/{notification_id}/read` | read receipts, kept per member |
| `GET /organizations/{organization_id}/objects`, `/facets` | the configuration catalogue: filtered by scope, type, site and deleted state, searched for literally in names, types and Mist ids, sorted with the id as tie-breaker, and every type and site in it counted |
| `GET /organizations/{organization_id}/objects/{logical_object_id}`, `/versions` | one object's identity, and its versions newest first with every protected secret redacted and no digest |
| `GET /organizations/{organization_id}/diff` | the structured diff between two versions of the organization: entries with display values only, secrets compared by fingerprint and never shown, lists matched by identity or position, reorders, sections, notable changes, counts, optionally without entries or limited to some sections |
| `GET /organizations/{organization_id}/diff/raw`, `/diff/export` | both redacted documents side by side with their line count, and the diff or an RFC 6902 JSON Patch as a download |
| `GET /organizations/{organization_id}/change-groups` | the change list: confirmed change groups in a window, newest first, filtered by severity (never at a past instant), actor and free text, each summarized from its projection (with this backend's own `object_types`, the changed objects' types sorted and without repeats, and `objects`, the first ten changed objects by id, type and name) with false zero alarms and failures a later success closed corrected on read, and its outcome withheld when read at a past instant (`as_of`, read as Pydantic reads a datetime) |
| `GET /organizations/{organization_id}/change-groups/{change_group_id}` | one change's detail: its summary, message, method, assessment and evidence, the objects it changed, the devices it reached, each known site's monitored devices (configuration, monitoring progress, the verdict and its metrics as of now) and the devices nothing monitored, and the other changes made to the same sites while it was monitored; read at a past instant (`as_of`) it withholds the outcome, is not found if made later, and counts only changes already made at the sites the audit named |
| `GET /organizations/{organization_id}/search` | global search: a literal, case-insensitive term (at least two characters, trimmed) over object names and types, change groups (audit id, actor, object names), the actors among them, sites (name or Mist id) and restore identifiers, ten of each at most, with the page shared one result per kind at a time |
| `GET /organizations/{organization_id}/point-in-time/markers`, `/mode` | the time bar: the newest 200 confirmed change groups in the window (`24h`, `7d`, `30d`) ending at the `X-Config-Guardian-As-Of` instant or now, oldest first, their severity withheld at a past instant; and whether the request browses the past, the instant echoed with the caller's offset and microseconds as Pydantic writes it |
| `GET /organizations/{organization_id}/point-in-time/state`, `/objects/{logical_object_id}` | an organization or one site reconstructed at `at` from the version history (the newest version observed by then, tombstones left out, an object deleted since flagged), and one object's version at `at`, the as-of instant or now |
| `GET /organizations/{organization_id}/workspace` | Viewer fallback for the live workspace subscription. Returns revisions, backup status and the member’s notification count. |
| `GET /organizations/{organization_id}/diagnostics` | Operator view of the latest sample report, delivery counters, processing backlog and retention setting. |
| `POST /organizations/{organization_id}/diagnostics/restore-check` | Operators can repeat the latest completed backup simulation without writing a restore plan or contacting Mist. |
| `GET /organizations/{organization_id}/diagnostics/audits/{audit_id}` | Operator lookup of the first matching audit receipt and status. An absent receipt returns `no_receipt`. |
| `GET /organizations/{organization_id}/overview` | the Overview: the badge counts from one facet (impact, recovery, approvals and failed restores withheld at a past instant) plus this backend's own `previous_change_groups`, the changes in the window of the same length just before, the newest 50 change summaries, and outside a past view the safety net (backup, webhook, reconciliation cadence, credential), pending approvals and failed restores no operator dismissed; `counts_only` stops after the counts |
| `GET`/`POST /organizations/{organization_id}/snapshots` | the snapshot history newest first, and a manual (or chosen kind of) snapshot queued as a `snapshots.collect` job unless one is in progress (409), a stale one released first; the answer's `task_id` is the job's id |
| `GET`/`POST /organizations/{organization_id}/approvals`, `GET /organizations/{organization_id}/approvals/{approval_id}` | two-person restore approvals: asking a second administrator to review one plan (the organization's policy rules it triggers, bound to digests of the reviewed plan, what was asked for and which objects change; an expired or invalidated request reopened for whoever asks, a rejected one refused), and the queue newest first, each status brought up to date (a plan whose digest moved invalidates, a lapsed window expires) |
| `POST /organizations/{organization_id}/approvals/{approval_id}/approve`, `/reject` | an administrator's decision, recorded once with one conditional write and never by the requester |
| `GET /organizations/{organization_id}/restores/targets` | operators: the objects a restore can write back (each one's newest version that is not a deletion, with its site's name), filtered by scope, site, type and text, with type and site facets that each ignore the filter they drive, in one aggregation |
| `GET /organizations/{organization_id}/restores`, `GET /organizations/{organization_id}/restores/{operation_id}` | operators: restore operations newest first, or one with its per-action progress, protected fields redacted, its approval brought up to date and whether policy needs one |
| `POST /organizations/{organization_id}/restores/{operation_id}/dismissal`, `DELETE` the same | this backend's own, operators: take a failed restore off the Overview (409 for any other status; a second dismissal keeps the first `dismissed_at` and `dismissed_by`), or put it back; the operation is otherwise unchanged and shows the two fields while dismissed |
| `GET /organizations/{organization_id}/restores/{operation_id}/verification` | operators: the post-restore checks an operation recorded, or a skipped placeholder before it ran |
| `POST /organizations/{organization_id}/restores/{operation_id}/prepare` | administrators, after a fresh second factor: back up live state with at most one of `administrator_token` or `mist_login` (neither: the stored service token, if it can write) and return the new plan for review (201), never queueing writes; a Mist account that still owes a second factor is a 409 with `mist_mfa_required` |
| `POST /organizations/{organization_id}/restores/{operation_id}/execute` | administrators, after a fresh second factor: queue a prepared plan with the session its backup retained (202), only for the administrator who prepared it |
| `POST /organizations/{organization_id}/restores/{operation_id}/compensation` | administrators: plan the reversal of what a failed restore applied (201), or return the compensation still awaiting review; refusals are 409 |
| `POST /organizations/{organization_id}/restores/{operation_id}/compensation/execute` | administrators, after a fresh second factor: queue the compensating plan with at most one of `administrator_token` or `mist_login` (neither: the stored service token, if it can write) (202) once it is reviewed, approved where policy needs it and free of errors |
| `POST /organizations/{organization_id}/restores/bundles/preview`, `POST /organizations/{organization_id}/restores/bundles` | operators, this backend's own: the dependency-aware restore of one object at one instant (`logical_object_id`, optional `at`, the Optional objects to `include`, the Recommended ones to `exclude`, the `secrets` typed for masked values, and the side content to leave out by object and slot in `exclude_side_content`), previewed group by group with the actions it plans and the side content it writes back, or stored as a planned operation with the bundle it came from, which the restore reads then show under `bundle` |
| `GET /system/health` | the service health tab (its rows are Rust's own, below) |
| `GET`/`POST /settings/alert-channels`, `PUT`/`DELETE /settings/alert-channels/{channel_id}` | this backend's own, administrators: where alerts go besides the in-app feed (email recipients, or a Slack, Microsoft Teams or webhook URL sealed and never returned), the least severity, the kinds and the organizations each channel takes |
| `POST /settings/alert-channels/{channel_id}/test`, `GET /settings/alert-channels/{channel_id}/deliveries` | this backend's own, administrators: send a test alert now and record the outcome, and the newest 50 deliveries (kept 30 days) |
| `GET`/`POST /settings/freeze-windows`, `PUT`/`DELETE /settings/freeze-windows/{window_id}` | this backend's own, administrators: the change freezes, see [Change freezes](#change-freezes). `name`, `starts_at` and `ends_at` (RFC 3339 with an offset) are required on `POST`; `note` and `organization_ids` (empty covers every organization) are optional. `PUT` changes what the body names, so ending a freeze early is a `PUT` of `ends_at`. Each freeze comes with its `phase` (`scheduled`, `active`, `ended`) and the number of `changes` made inside it |
| `GET /organizations/{organization_id}/freeze-windows` | this backend's own, everyone: the freezes that cover the organization and are scheduled, running or ended in the last 30 days, each with the changes made inside it in this organization |
| `GET`/`POST /settings/mcp-tokens`, `DELETE /settings/mcp-tokens/{token_id}` | this backend's own, administrators: the access tokens AI clients present to the MCP endpoint. A token is returned once, on creation; only its SHA-256 digest is stored. It may be limited to some organizations and given an expiry |
| `GET /settings/git-mirrors`, `PUT`/`DELETE /organizations/{organization_id}/git-mirror`, `POST /organizations/{organization_id}/git-mirror/sync` | this backend's own, administrators: each organization's Git mirror, see [Git mirror](#git-mirror). The access token is sealed and never returned; a blank token on `PUT` keeps the stored one. `sync` pushes now and answers 200 with `ok` and `detail` whether or not the push succeeded |
| `GET /organizations/{organization_id}/policy`, `POST …/policy/evaluate`, `PUT …/policy/rules/{rule_id}`, `PUT`/`DELETE …/policy/findings/{finding_id}/acceptance` | this backend's own, see [Configuration checks](#configuration-checks): the rules and the findings that are not resolved (everyone); read the configuration now, accept a finding with an optional note or reopen it (operators); switch a rule on or off for the organization (administrators). Every write answers with the same body as the read |
| `POST /mcp` (not under the API prefix) | this backend's own: the read-only MCP endpoint, see [MCP](#mcp) |

Around every route, as in Python: the client address a trusted proxy forwards, read as uvicorn reads it
(`FORWARDED_ALLOW_IPS`), Starlette's CORS behaviour with the configured origins, the refusal of writes to
organization state under `X-Config-Guardian-As-Of`, FastAPI's 404, 405 and 422 bodies, and the signed-in user taken
from a live cookie session (CSRF checked on every state-changing request) or else a bearer access token. Sessions,
throttle counts and sign-in challenges live in the same collections, written the same way, so either backend honours
what the other wrote. Passwords are Argon2id with pwdlib's parameters; tokens are HS256 JWTs checked as PyJWT checks
them.

Where Rust answers differently, on purpose:

- The organization's stored service token may be one that can write (Mist role `admin`, `super_admin` or
  `write`): onboarding, replacing and re-verifying accept it, where Python refuses it with "The stored service token
  must be read-only". Preparing a restore, and executing a compensation, with neither `administrator_token` nor
  `mist_login` then back up and write with it; Python requires exactly one of them. A read-only stored token is
  refused there with "The stored service token is read-only: supply administrator_token or mist_login". The API
  comparison leaves writable tokens out; `tests/restore_execution.rs` covers them.

- A bearer token whose subject is not an object id: Python fails with 500 (bson's `InvalidId` is not a
  `ValueError`); Rust answers 401 like any other bad token.
- `GET /health` reports the Rust service's own version.
- Responses are compressed when the client accepts it, which adds `Vary: accept-encoding`.
- Passkey registration refuses the device-specific attestation formats (`tpm`, `apple`, `android-key`,
  `android-safetynet`) that py_webauthn would verify. Registration asks for attestation `"none"`, and browsers then
  send `none` (or self attestation) whatever the device.
- A registration whose COSE key lacks a required parameter is refused with 400; Python fails with 500 (a `KeyError`
  it does not catch). P-384 and P-521 keys, which no offered algorithm uses, are refused too.
- Mail: a STARTTLS command the server refuses ends the send as `failed`; smtplib carries on unencrypted, which
  would send the password and the token in clear. TLS failures, a refused `EHLO` and other unusual network errors
  are reported in Rust's words, and a multi-line server reply is joined with spaces rather than newlines.
- Service health lists the API, MongoDB, the job queue, the workers, storage and Mist reachability. Redis, Celery and
  InfluxDB are gone, so their rows are too: the queue row counts queued and running jobs, and the workers row is
  degraded when a due job has waited over a minute or no runner has taken a scheduled slot for three minutes (every
  process that runs jobs takes one a minute). A failed check reads `Unavailable (database error)` rather than
  naming a Python exception. The API, MongoDB, storage and Mist rows check and word what Python does.
- Mist answering a sign-in with a body that is not JSON: Python reports the JSON decoder's message
  (`Expecting value: line 1 column 1 (char 0)`), Rust says `Mist returned an invalid login response` or
  `Mist returned an invalid identity response`.
- An AI provider the client cannot reach: Python names httpx's exception, which reqwest does not distinguish as
  finely. A refused or unresolved connection reads `ConnectError`, a connection closed early `RemoteProtocolError`,
  and an address that is not a usable URL `UnsupportedProtocol`, where Python fails with 500.
- A time zone that exists only in the host's own zoneinfo (`localtime`, on a host that has one) is refused: Python
  also accepts the names under its `TZPATH`, which depend on the machine, and the Python image has none beyond
  `tzdata`'s.
- A provider's summary whose JSON object holds a `NaN` or `Infinity` literal, a lone surrogate escape or an integer
  beyond 64 bits is read as plain text by Rust (the whole answer becomes the summary, with no cards); Python reads
  the object. An answer like that is far outside what the prompt asks for.

## Tests

```sh
scripts/check.sh                                                   # format, lint, unit and golden tests
GUARDIAN_TEST_MONGODB_URL=mongodb://localhost:27017 scripts/check.sh --mongo   # plus every MongoDB test
```

The golden data in `crates/guardian-core/tests/data` was recorded from the Python backend by generators that ran its
own code (`tools/gen_*.py`), before it was removed from the repository. The tests below that compare with Python
compare with that recording. Git history up to v0.9.4 has the generators and the Python code, should a recording ever
need to be made again.

With MongoDB, `tools/gen_capture.py` ran Python's ingestion and processing services over 60 generated
scenarios (signed deliveries, snapshots, a fake Mist API answering with pages, retries, failures and broken replies,
objects changing, disappearing and coming back, digests rewritten as older releases wrote them, snapshots lost or still
running, change groups stripped back to what older releases stored, projection backfills, digest migrations over
digests old releases wrote or nothing reproduces) and dumps what they
recorded; `tests/capture.rs` replays the scenarios in Rust and must record the same receipts, objects, versions,
digests, changed fields, references, snapshot manifests and change groups (every stored field, projection included),
after the same Mist requests. It does the same for the retry
sweep over 40 sets of receipt states.

With MongoDB, `tools/gen_read_model.py` ran Python's change-group read model over 1,000 generated change groups
and their monitoring sessions (zero SLE values with and without sampled traffic, cached verdicts gone stale, failures
followed by later successes, scopes that moved, excluded objects, past instants) and reads 2,000 query instants as
Pydantic does, and reads each corrected session as one device's impact at a fixed instant, live and historical (lifecycle
instants before and after it, rollbacks, stale verdicts); `tests/read_model.rs` must render the same summaries, the same
corrected groups and sessions, the same device impacts, and the same instants or errors. A committed copy with 300 groups runs without MongoDB.

`tools/gen_api.py` sent the request scenarios of `tools/api_scenarios.py` to the Python API (through its ASGI app, on
a fresh database per scenario): several browsers with their own cookies, documents inserted, stored clocks moved back,
bearer tokens minted, authenticator codes computed, passkeys created and used, mail settings stored and invitations
mailed to a scripted mail server, connection tests against it, configuration catalogues and their versions read and compared,
organizations onboarded and Mist sign-ins answered by a
scripted Mist API (each answer in turn: a status, JSON or a raw body, cookies, or a dropped connection; every region
points at it, so the host each region names is compared separately), each scenario under its own settings where it
needs them. It recorded every response (status, the headers a browser acts on, cookies with their
attributes, the JSON body, the messages the mail server received, the requests Mist received with the headers that
carry a credential and their JSON body) and the stored sessions, accounts, throttle counts, challenges, settings,
notifications and organizations, with each sealed setting opened to show its context, free of generated ids,
random tokens and clocks but keeping which digest belongs to which token, every token's claims, and each timestamp's
distance from the start in minutes. `tests/api.rs` sends the same requests to the Rust router and must record the same.

The registry (`crates/guardian-core/data/registry.json`) and the time zone list were exported from the Python code, and
the golden values the Rust tests must pass were generated by it (`tools/gen_golden.py`), among them a thousand structured diffs, raw views and JSON Patches
between related configurations, two thousand answers to the agent's action schema, near its valid shapes, with
the verdict Python's `jsonschema` gives each, and the AI evidence and prompts for 600 diffs with what Python reads
from 1,500 provider answers, and Guardian's change sets with their bounded views for 450 audits, 3,600 near-valid
contracts read in strict mode, 150 evidence registries, the coverage ledger and deployment pairing for 350
audits with their device events, 260 Reader sessions with every call, rule read, rejection and transport request, 400 rule plug-in runs over
random WLAN, switch port and DNS changes with every read, plan, evidence item and conclusion, and 250 agent runs against
a scripted model with every stored step, prompt hash, MCP request and conclusion, 700 compositions with their
verdicts, 250 reports and 1,160 repository writes and reads. `.github/workflows/backend-rs.yml` runs all of it on every
pull request that touches the backend or the web application.

The relationship catalog (`crates/guardian-core/data/relationships.json`) has no Python counterpart: it describes Mist
itself. `tools/check_catalog.py <mist.openapi.json>` checks that every field path in it leads to an id field in the
public Mist OpenAPI specification (github.com/Mist-Automation-Programmability/mist_openapi), and `scripts/check.sh` runs
it when `GUARDIAN_MIST_OPENAPI` names a downloaded copy. The Rust tests check that every catalogued type is in the
registry and every registry type is catalogued.

Deletion tracking is Rust's own too, so `tests/deletions.rs` checks it against MongoDB and a small fake Mist rather
than against Python: children tombstoned with their parent and only those, the same site kept apart, a site gone from
a complete read, singletons and failed reads left alone, delete audits with and without an id, and nothing beyond
Python's site cascade while it is off.

`tests/bundle.rs` checks the bundle against history written by the capture code: a deleted WLAN template with its
WLANs, rules and tunnel, a deleted site with its content and assignments, children kept to their own site and parent,
live objects, instants, ticks that are refused, masked secrets, a site and its information written once, and the
order the actions run in.
`tests/bundle_routes.rs` drives its routes through the router: roles, validation, a preview that stores nothing,
the stored plan with its approval rules and digest, the plan read back, and secrets typed at review.
`tests/restore_executor.rs` and `tests/mist_write.rs` cover a device assigned through the inventory, left where an
administrator moved it, or not sent at all.

`guardian-core/tests/change_scope.rs` covers every row of the scope map: each WLAN field family, removal by deletion,
disabling or renaming, RF templates and AP radios per band, switch ports with disabled ports and port profiles,
routing per family, gateway WAN, an access point's own resolver, template assignments widening to the families they reach, objects never pushed,
created or deleted templates, and fields every diff ignores.

`guardian-core/tests/outage_verdict.rs` passes a clean, attributable drop through every test and then breaks one test
at a time: thin traffic on either side, a weighted rate against a mean of percentages, window boundaries and the
settling minutes, the normal band and its minimum history, a single check against two, a late or pre-existing drop, a
shared or unmeasured control group, an unexplained classifier, an overlapping change, hard device and client evidence
(possibly, not likely, when another change overlaps), removed SSIDs and disabled ports, and scopes that reach no device
or that nothing measured: both are not monitored, each with its reason, and never no impact.

`tests/outage_collection.rs` parses summaries and impact summaries with gaps, missing names and counts beyond their
totals, checks each read's path, window and token against a scripted Mist and that failures name the status and path
only, then collects WLAN, radio, switch and gateway WAN changes from a scripted site: the affected and control groups, the
window rounding and cap, the same hours on previous days and days without traffic, classifier totals across devices,
the device limit and the whole-site fallback, shared readings, every failed read and discovery, and a collected change
graded likely.

`tests/outage_evaluation.rs` stores change groups, object versions and device events and sweeps them against a scripted
Mist, each test in its own database: a WLAN change that breaks connections goes from possibly to likely and is final
after its last check, a healthy one has no impact, a failed push and the reached devices' own outages are evidence
while other devices, other sites, other changes' pushes and late-delivered earlier events are not, an organization
template is evaluated at each site its devices report, objects of other sites stay out of the scope, a push received
later moves the next check and the six-hour limit ends an evaluation, overlapping changes inside the window lower the
grade and those outside it do not, device outages with another change at the site are only possibly, a change that
names the site only through an object it changed overlaps, an unreadable token or a vanished change group is recorded, old changes are not picked up,
and an evaluation another sweep claimed is skipped. Its replay tests grade a past change as the job does without
writing anything, compare it with the worst of Python's sessions, grade kept measurements again with other thresholds
while Mist is down, fail every signal when the token cannot be read or is not a header value, keep to the window and
organization asked, start where the job starts, let each check see only what had been received, flag overlapping
changes, count the not monitored rows by reason, and leave unchecked a push dated past the six-hour limit. A flagged evaluation keeps its worst grade and
records when it recovered, and each scope item names its object's place in the change group.

`tests/outage_routes.rs` stores change groups and evaluations and calls the outage routes, each test in its own
database: the default list keeps flagged changes, ongoing or recovered, newest first, and filters by grade, window
and organization and pages; a change at several sites takes the worst grade, the earliest onset and the latest
recovery; the detail shows each site's signals, tests, evidence, intended effects and scope, and the overlapping
changes at its window's edges, including those that name a site only through an object; a not monitored site says why,
and one stored before the reason existed reads as reaching no device; operators give, replace and withdraw feedback while viewers may not; and each grade
reads as one sentence.

`tests/ai_provider.rs` drives the AI provider client against a provider on loopback: the request it sends, with and
without a key, a key that cannot be a header, connections refused, dropped or stalling, the response limit and a
byte order mark. The API replay scripts the provider as it scripts Mist, so the settings, connection test, probe and
model routes are compared with Python's answers request by request, with the requests the provider received and the
audit rows.

`tests/mist_stats.rs` ports Python's SLE and telemetry client tests against a scripted HTTP server: discovery and
its failures, spellings and scopes, quiet and malformed answers, the anchored baseline and its sample counts, the
allowlist and how values are stored, every pagination branch, foreign cursors, and selected or unsupported sources.
`tests/monitoring_events.rs` replays scenarios that `tools/gen_monitoring.py` ran through Python's own event service
against MongoDB and a scripted Mist: change, configured, incident, recovery and revert events in random orders,
recoveries delivered before their outage, overlaps, repeats, event times out of bounds, and SLE or device reads that
fail. Each must leave the same sessions, field by field and in Python's field order, from the same Mist requests.

`tests/mist_write.rs` drives the write client against a scripted HTTP server: every method and scope, retries and
their delays, unconfirmed outcomes, a session's headers and sign-out. `tests/restore_safety.rs` ports Python's capture
and write-guard tests against MongoDB: drift, name collisions per scope and WLAN template, objects under a site the
plan recreates, masked secrets, reversals already undone, and diagnostics that never log a value.
`tests/restore_executor.rs` ports the executor tests against MongoDB and an in-memory Mist: completed, failed and
compensable outcomes, redelivery, credentials, a busy organization, the janitor and a stolen lease mid-run, the
heartbeat, identities, recreated sites and remapped ids. `tests/restore_verification.rs` covers each verification
check, the reconciling snapshot (queued, skipped while another runs, closed when the queue refuses it) and the
monitoring windows. `tests/restore_execution.rs` drives prepare and execute through the router against MongoDB and a
scripted Mist over HTTP: the credential's validation, the backup and the plan built over it (objects left out at
review are not backed up), refusals that sign the
session out, the approval that follows or does not, the reservation and its release, the job running the plan, and compensation: what is reversed and how, unconfirmed
writes, masked secrets, earlier compensations and execution with a fresh credential.

## Image

```sh
docker build -f backend-rs/Dockerfile --target service .   # from the repository root
docker build -f backend-rs/Dockerfile --target with-ui .   # also serves the Angular application
```
