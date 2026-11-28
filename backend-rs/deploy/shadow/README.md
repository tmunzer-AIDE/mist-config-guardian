# Shadow run (phase 1 gate)

The Rust service runs beside the Python release for 14 days. It is fed by a second webhook of the lab organization
and writes to its own database, `mist_config_guardian_shadow`, on the release's MongoDB. Python keeps serving
everything; nothing it reads or writes changes. Every day, `guardian shadow-compare` reads both databases and reports:

- events the Rust service lost;
- receipts the two backends processed differently;
- every object an audit changed whose resulting digest, changed fields or event differ.

The gate passes after 14 days of reports with nothing lost and nothing different, apart from differences explained
below.

The steps assume the release `config-guardian` in namespace `mist`, with the chart's secret
`config-guardian-mist-config-guardian-secrets` and the Python database `mist_config_guardian`. Adjust the names if yours
differ.

## 1. Build and push the image

From the repository root, on `main` with phase 1 merged:

```sh
docker build -f backend-rs/Dockerfile --target service -t <registry>/guardian-rs:<tag> .
docker push <registry>/guardian-rs:<tag>
```

## 2. Give the shadow run its own MongoDB user

This step is a safety guard. The release's pods sign in as MongoDB's root user, which may write every database. A
separate user lets MongoDB itself stop the shadow service from writing anywhere but its own database, while it can
still read the Python one for the daily comparison.

Open a shell in the MongoDB pod signed in as root. With the bundled MongoDB of this chart, the pod already holds the
root login (the user is `MONGODB_ROOT_USERNAME` of the release secret), so nothing needs to be typed:

```sh
kubectl -n mist exec -it deploy/config-guardian-mist-config-guardian-mongodb -- \
  sh -c 'mongosh -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin'
```

Then create the user, choosing a password made only of letters, digits and `-._~` (if pasting it at the prompt fails
with "Prohibited character", the paste carried hidden characters: type it, or write it in place of `passwordPrompt()`
as a quoted string):

```js
db.getSiblingDB("admin").createUser({
  user: "guardian_shadow",
  pwd: passwordPrompt(),
  roles: [
    { role: "readWrite", db: "mist_config_guardian_shadow" },
    { role: "read", db: "mist_config_guardian" },
  ],
})
```

Then store its connection string:

```sh
kubectl -n mist create secret generic guardian-shadow \
  --from-literal=MONGODB_URL='mongodb://guardian_shadow:<password>@config-guardian-mist-config-guardian-mongodb:27017/?authSource=admin'
```

To skip the separate user, put the root login in the secret instead (`mongodb://<root user>:<root password>@...`,
percent-encoding any character other than letters, digits and `-._~`). The shadow service still writes only the
database `MONGODB_DB_NAME` names, but MongoDB no longer enforces it.

## 3. Deploy

Fill in the `<...>` placeholders in `shadow.yaml` (image, public host, ingress class, TLS secret), then:

```sh
kubectl -n mist apply -f backend-rs/deploy/shadow/shadow.yaml
kubectl -n mist rollout status deploy/guardian-shadow
```

This creates:

- a one-replica Deployment;
- its Service;
- an Ingress that publishes only `/api/v1/webhooks/mist/`;
- a NetworkPolicy that lets this pod reach the release's MongoDB, and nothing else changes.

## 4. Copy the lab organization and take its first snapshot

The image has no shell, so each command runs the binary directly:

```sh
kubectl -n mist exec deploy/guardian-shadow -- guardian shadow-seed \
  --primary-db mist_config_guardian --organization <lab Mist org id>
kubectl -n mist exec deploy/guardian-shadow -- guardian snapshot --organization <printed database id> --kind initial
```

The copy keeps the organization's database id, its encrypted service token and its webhook secret. It does not keep
its first-snapshot mark, so the snapshot above sets it for the shadow database. Reconciliation then runs on the lab
organization's own schedule, in the shadow database only.

## 5. Add the second webhook in Mist

In the lab organization, add an organization webhook with:

- the same topics as the existing Guardian webhook;
- the URL `https://<shadow-host>/api/v1/webhooks/mist/<database id>`;
- a secret.

The shadow copy verifies deliveries with the existing webhook's secret, so give the second webhook the same one.

If you don't have that secret in plaintext, give the second webhook a new secret and store it in the shadow copy
only. The image has no shell, so run `guardian` from a workstation instead (`cargo build --release -p
guardian-server` in `backend-rs/`), with `kubectl -n mist port-forward svc/config-guardian-mist-config-guardian-mongodb
27017` open:

```sh
export MONGODB_URL='mongodb://guardian_shadow:<password>@localhost:27017/?authSource=admin'
export MONGODB_DB_NAME=mist_config_guardian_shadow
read -rs CREDENTIAL_ENCRYPTION_KEY && export CREDENTIAL_ENCRYPTION_KEY   # the release's key
read -rs GUARDIAN_SHADOW_WEBHOOK_SECRET && export GUARDIAN_SHADOW_WEBHOOK_SECRET
./target/release/guardian shadow-seed --primary-db mist_config_guardian --organization <lab Mist org id>
```

Reading both values with `read -rs` keeps them out of the shell history and off the screen.

Check that deliveries arrive: `kubectl -n mist logs deploy/guardian-shadow` shows each receipt, and the next audit in
the lab organization appears in the comparison.

## 6. Compare, daily

```sh
kubectl -n mist exec deploy/guardian-shadow -- guardian shadow-compare \
  --primary-db mist_config_guardian --organization <lab Mist org id>
```

The window runs from the shadow's first snapshot to 15 minutes ago (`--since` and `--settle-minutes` change it). The
command exits with status 2 when something was lost or differs, and `--json <file>` writes the full report.

Some differences are not the port's fault, and the report's examples show which:

- **A digest or changed fields that differ, with the object's next audit agreeing again.** The two backends read the
  object from Mist a few seconds apart, and Mist changed in between.
- **Changed fields that differ on an object Python had recorded differently before the shadow started.** The fields
  compare against each side's previous version, and the shadow's history starts at its first snapshot.
- **A Python-only failure or a Rust-only failure with a Mist read error.** That is one transient read, which the retry
  sweep repeats on the side that failed.

Anything else is a finding to fix before cutover.

## Phase 2 gate: sign in to the Rust service

The same deployment serves the phase 2 gate: existing accounts sign in to the Rust service, and its routes answer as
Python's do. It needs the image built from `main` with phase 2 merged.

1. Copy the accounts, their passkeys and the application settings into the shadow database, and check each one as a
   sign-in would read it (password hash, authenticator secret, every passkey's key). Nothing is printed but counts and
   database ids. Run it again whenever you want a fresh copy; it replaces the previous one.

   ```sh
   kubectl -n mist exec deploy/guardian-shadow -- guardian gate-accounts --primary-db mist_config_guardian
   ```

2. Straight after, before anyone signs in on either side, ask both APIs the same read-only questions as every active
   account (profile, passkeys, settings, the user list for administrators). Each difference is printed with both
   answers.

   ```sh
   kubectl -n mist exec deploy/guardian-shadow -- guardian gate-compare \
     --python-url http://config-guardian-mist-config-guardian-api:8000
   ```

3. Publish the shadow host's frontend and API, then sign in at `https://<shadow-host>/` with your password, then with
   your authenticator code, and check your profile, sessions and the user list. Pages for configuration history and
   restore are not ported yet and show errors.

   ```sh
   kubectl -n mist apply -f backend-rs/deploy/shadow/gate.yaml
   ```

   Passkeys are bound to the production host, so a browser does not offer them here; step 1 checked that Rust can
   verify each one. Do not invite anyone from the shadow host: the copied mail settings would send a real invitation.

4. When the gate is done: `kubectl -n mist delete -f backend-rs/deploy/shadow/gate.yaml`. The shadow run carries on.

The gate passes when both commands report PASSED and every sign-in in step 3 works.

## 7. End the shadow run

Delete the second webhook in Mist, then:

```sh
kubectl -n mist delete -f backend-rs/deploy/shadow/gate.yaml --ignore-not-found
kubectl -n mist delete -f backend-rs/deploy/shadow/shadow.yaml
kubectl -n mist delete secret guardian-shadow
```

Then drop the `mist_config_guardian_shadow` database and the `guardian_shadow` user in MongoDB. The Python release is
untouched throughout.
