# Envarin Community server

This Java 21 proof of concept delivers a signed, encrypted test bundle from a publisher to a deployment account. Keycloak authenticates machines and interactive CLI users. One user can explicitly switch between a direct relationship and an organization membership. Quarkus checks the selected relationship and current PostgreSQL grants. The receiving Rust client verifies and decrypts locally.

**Synthetic data only.** The server accepts fixed experimental profiles. The project workflow uses a synthetic value to provision a recipient device. The owner can then share encrypted configuration sets with that device. Recovery for these sets is outside the experiment.

## Workload identity

See [fleet management](federation/README.md#environment-fleet-management) for signed device groups, rollout gates and health reports.

See [attested deployments](federation/README.md#attested-deployments) for independent TPM verification, continuous monitoring and automatic suspension of workloads, Agents, CI runners and witnesses.

Use the [federation guide](federation/README.md) to prepare scoped Keycloak clients for Kubernetes and GitHub Actions and test short-lived Vault database leases. The [protected device lab](federation/README.md#protected-device-lab) adds automatic device creation and passwordless workload startup.

## Automated secret rotation

The [rotation lab](examples/lab/rotation.md) covers external API keys, governed updates to linked sets, deployment checks, revocation verification and restart recovery.

## Automated access reviews

The [access review guide](examples/lab/access-reviews.md) covers per-environment schedules, signed recertification, automatic suspension, grant retirement and recovery checks.

## Run locally

Use a JDK 21, Python 3.12 and Docker with Compose v2 on macOS or Linux. The Maven wrapper downloads Maven and public dependencies. No other Envarin repository is needed for the build or the first test.

```sh
./mvnw verify
python3 examples/lab/run.py
```

For a fresh encrypted exchange, an automated Keycloak sign-in test and the three-account provisioning workflow, install Dart and Rustup. Use a matching [client checkout](https://github.com/Envarin/envarin) containing `scripts/connect.sh` and member-v1, project-v1 and config-v1 vault support.

```sh
python3 examples/lab/run.py --client ../envarin
```

To run the [three-account administration walkthrough](examples/lab/administration.md), use a private terminal and separate client sessions. This starts an empty application database. The user, partner administrator and customer owner create their relationships and projects through the API.

```sh
python3 examples/lab/run.py --client ../envarin --workspace
```

For the preconfigured identity-switching demonstration, run the following command on a private terminal. It displays credentials for a temporary lab user and two disposable vaults. See the [interactive walkthrough](examples/lab/README.md).

```sh
python3 examples/lab/run.py --client ../envarin --interactive
```

The [runner](examples/lab/run.py) starts PostgreSQL 17 and Keycloak in an isolated Compose project on random loopback ports. A local Quarkus process applies the [Flyway migrations](migrations). The runner restarts it without migration credentials before the client tests. The lab generates temporary passwords, imports a [development realm](examples/lab/envarin-realm.json) and uses a disposable database. It stops its processes and removes its Compose resources on exit. Docker administrators can inspect the development credentials. Use the lab only on a trusted host.

The first test uses the frozen public exchange. It checks missing and invalid tokens, wrong audience, missing scope, relationship and route isolation, pin mismatch, malformed and oversized inputs, concurrent publication, a byte-exact read after a Quarkus restart and grant expiry and revocation with existing tokens. A warning about the deliberately incorrect audience is expected.

The optional [Dart driver](examples/lab/exchange.dart) creates two in-memory peers in one process. It passes their public pins directly to the trusted provisioning harness. The two service accounts obtain independent tokens and exercise the real HTTP API. The receiver uses the original source pin and receipt held outside the API to verify the response. A successful run reports local decryption of revision 2.

## Flutter desktop and web

With a matching Flutter and Rust client checkout, run the following in a private terminal after `./mvnw -q verify`. Add the Rust target `wasm32-unknown-unknown` for the pinned client toolchain first. Omit `--macos` for web only.

```sh
python3 examples/lab/flutter_workspace.py --client ../envarin --macos
```

The launcher binds the web origin before starting the disposable realm, creates a temporary client environment file, builds the UI and serves it until you press Return. It prints temporary credentials only in the interactive terminal. Use `--check` to build and stop without displaying credentials. For a separately served build, use `python3 examples/lab/run.py --client ../envarin --workspace --ui-origin http://127.0.0.1:8148` and copy the three printed public settings to the client’s ignored `apps/flutter/.env`.

For an existing test realm, use these public Keycloak clients with the standard flow, required S256 PKCE, no direct grants, no service accounts and no implicit flow. Include the interactive scope and the API audience as in the lab. Keep the two interactive IDs reserved when registering machines.

| Client | Redirect and origin |
| --- | --- |
| `envarin-cli` | CLI and macOS use the native loopback redirect `http://127.0.0.1/callback` with an ephemeral port |
| `envarin-web` | Use the exact web origin with a trailing slash for the redirect and without the slash for Web Origins |

Set `ENVARIN_UI_ORIGIN` on Quarkus to the same exact browser origin to allow cross-origin API calls. Keep it unset for same-origin or native-only use. See [Quarkus CORS configuration](https://quarkus.io/guides/security-cors) and [Keycloak browser client configuration](https://www.keycloak.org/securing-apps/javascript-adapter).

After running `python3 scripts/test_workspace.py` from the client repository, run `python3 examples/lab/flutter_check.py ../envarin` here to test both client registrations, CORS allow/deny behavior, explicit device selection, encrypted CRUD, revision conflicts and revocation. The harness drives the Dart client with disposable owner, partner administrator and member accounts. It covers partner membership, direct relationship isolation, invalid device codes, signed verification and provisioning, restricted grants, superseded revisions, refresh and revocation. It does not automate the OS file chooser.

The connected workspace lists invitation routing IDs and device eligibility via `GET /v1/access`. An active recipient can list grant metadata for the selected relationship and device via `GET /v1/sets/received/{invite}`. The response contains set and grant IDs, revision, rights and stale status. Fetching the encrypted view still requires the audited `GET /v1/sets/{set}/grants/{invite}/read` request.

### Owner dashboard

`GET /v1/sets/projects/{project}/dashboard` requires an active owner relationship and an unarchived project. The no-store response is scoped to the selected device. It includes current encrypted heads for local title verification, environment labels, pending proposal routes, vote counts by change and environment, deployment metadata, active recipient routes and service deadlines. The partial flag indicates other holdings in this project. The endpoint follows the inventory limits of 64 sets and 256 environments per device and project. It needs no additional schema migration or database grants beyond V26.

A supplier proposal moves out of the proposal queue while its change is pending. The client joins recipient labels and deadlines from the existing access directory. It compares the latest supplier confirmation and each non-withdrawn release against the set head. Runtime verification uses the existing release evidence endpoint and a separately held receipt. Neither key names nor plaintext values, proposal contents or runtime outcomes are included in the dashboard response. Reopen the ordinary review, deployment or access flow for an authoritative check before acting.

Use matching server, Flutter and Rust builds. `python3 examples/lab/flutter_check.py ../envarin` tests owner isolation, publication, expiring access, supplier confirmation, verified drift and replacement of a release.

### Invitation terms and shared comparisons

Apply [V23](migrations/V23__invitation_lifetimes.sql) after V22 before upgrading the API and recovery tools. The application role needs its existing table access on `project_invite` including insert access to the new columns.

- `POST /v1/admin/environments/{env}/invitations` accepts both `acceptHours` (1–720) and `accessDays` (1–3650). The invitation must be accepted before its deadline. Acceptance starts the separate access term in 24-hour days. Existing requests omitting both keep the single 24-hour deadline. Existing records stay unchanged. Set `ENVARIN_MEMBERSHIP_DAYS` (1–3650, default 30) for newly registered memberships. The first expiring membership or invitation limits access. Revocation and suspension still take effect independently.
- `GET /v1/access` returns `accept_until`, `access_days`, `expires` and `membership_limit`. Timestamps are epoch seconds. The latter two fields describe the invitation deadline in its current state and the earliest known membership cutoff. Renew by issuing a replacement invitation and verifying the device again.
- `GET /v1/sets/received/{invite}` includes `historical` and `pending`. `GET /v1/sets/{set}/compare/{left}/{right}` checks both invitations under one selected relationship and device, returning two encrypted current views under the set lock. A historical pin or withheld entry prevents comparison. The client checks signed grant IDs, revision, rights and device bindings before local comparison. `secret.compare` requires `secret.name` and is separate from `secret.read`. It never authorizes an export.
- `GET /v1/sets/{set}/delivery/{env}/{revision}/{source}` returns the published set timestamp and latest export, supplier deployment confirmation, release issuance, environment report and job report for one environment. Each event has a kind, revision and recorded UTC epoch seconds. Only an export has a format. Absent events mean no record. Issued releases and receipts can refer to inactive releases or earlier revisions. No report outcome, identity, target, key or value is included. This no-store summary is server metadata. Verify signed checks separately on the owner device.
- Use `owner` as source on the holder device or the exact live grant ID for a recipient. The opt-in signed right `delivery.read` requires `config.read` and allows activity across exporters, including records predating the grant. The API checks the selected relationship and device, environment, grant, review state and current revision. Historical pins and incomplete projections cannot read activity. No migration or implicit grant upgrade is needed. Update participating clients, Agents and server before issuing this right.
- `GET /v1/sets/{set}/shared-history/{env}/{revision}/{grant}` requires a current, complete share with `history.read`, `delivery.read` and `config.read`. The no-store response follows at most 32 consecutive grants for the same invitation, rights, set and environment, stopping at a manual share, review boundary or delivery gap. The read is audited. Older grant packets remain inaccessible. No key name or entry selector is sent to the API.
- Each revision contains its UTC publication time, the current display name of the revision signer, the recorded approval threshold and approving display names for this environment, and the most recent matching export format and timestamp if present. The published change must contain the exact revision packet. The supplier who proposed a change cannot count toward its approval threshold. File handoffs for another environment or revision do not count. The client maps the metadata to a local key using change markers inside the signed encrypted projection. These records are for investigation and carry no independent audit proof.
- The connected client submits imports through ordinary signed revision batches. A successful export handoff reports metadata through the existing exports endpoint. A browser receipt records a download request. It cannot establish persistence or runtime deployment.

Run `python3 -B examples/lab/invitation_lifetimes.py` from the server checkout for a disposable PostgreSQL test of the V22 upgrade, legacy restoration and accepted V23 deadlines.

## Guided first project

Use the matching connected client and server on V27. This workflow needs no new migration or database grants. Organization creation and proof of device enrollment still use the existing membership endpoints. The customer needs an interactive Keycloak account.

`POST /v1/sets/first-project/{org}` requires an active selected owner device. The client submits exactly five fields. The `project` and `set` UUIDs are generated before local encryption. The `name` field labels the project, `environments` lists 1–12 distinct labels, and `packet` carries a signed initial revision. Base and Base configuration are reserved. Environment uniqueness ignores ASCII case. The API receives neither the plaintext set title nor configuration entries.

The transaction serializes guided and manual creation by organization. It rejects a second first project (including archived predecessors) with 409. It assigns environments to the enrolled device, checks the usual revision signature, holder, context and capacity, and writes the normal project, environment and revision events. Any failure rolls back the entire project. Organization enrollment is separate and survives a cancelled setup. The response includes project and set IDs, revision 1 and an environment name-to-ID map. Refresh the project list after an uncertain response.

Run `python3 examples/lab/flutter_check.py ../envarin` to exercise rollback on duplicate labels or an invalid packet, owner authorization, replay refusal and reopening the encrypted set after a new login.

## Notifications and reminders

Apply [V27](migrations/V27__notifications.sql) after V26 and upgrade the API, client and restore tools together. In addition to existing lab privileges, grant the API role the following access.

```sql
GRANT SELECT ON notification_inbox,notification_channel TO delivery_api;
GRANT SELECT,INSERT,UPDATE ON notification_preferences,notification_state TO delivery_api;
```

All endpoints require the active relationship header and selected device. The inbox is a live projection of authorized workflow metadata. It stores no copies of event bodies, entry names, values or decrypted changes. Business actions still go through their normal endpoints.

- `GET /v1/notifications` returns the device, membership, settings, active route IDs and current reminders. Refresh after mutations. Approval readiness reflects recorded votes. Verify the change before publishing. Proposal outcomes use the last 30 days of submissions. The runtime check prompt lasts five minutes and carries no verdict.
- `PUT /v1/notifications/preferences` replaces all settings. Supply `topics` as a unique subset of `proposals`, `approvals`, `publication`, `access`, `deployment`, `checks`, plus `days` as 1, 7, 14 or 30 and both `email` and `webhook` as null or a currently available binding UUID. Defaults are all topics, seven days and no external delivery. An empty array mutes everything.
- `POST /v1/notifications/{notice}/{action}` accepts `read`, `unread`, `hour` or `tomorrow` (24 hours). Read and unread clear snooze. A stale or inaccessible identifier returns 409. Authorization and expiry still apply at wake time.
- The API cannot register destinations. Optional delivery services provision expiring bindings separately. Only a live, opted-in binding can see eligible unread items through the dispatch view. The view excludes runtime checks. Keep delivery privileges separate from the API role.

Run `python3 examples/lab/flutter_check.py ../envarin` to exercise the connected API with synthetic identities, including cross-relationship refusal, snooze, topic filtering, proposal decisions and deployment reports.

## Backup and secure restoration

The [recovery guide](recovery/README.md) covers encrypted PostgreSQL backups, incremental recovery checkpoints, independent rollback detection and an isolated restore drill. The [managed workflow](recovery/managed.md) adds threshold approvals, scheduled captures, periodic exercises and authorized expiration of closed backup chains. [Backup key rotation](recovery/managed.md#rotate-backup-keys) covers custodian changes, compromised devices and verified suite migration. The full lab exercises both recovery paths with synthetic data.

### Continuous owner recovery

Apply [V24](migrations/V24__continuous_recovery.sql) and [V25](migrations/V25__recovery_exercises.sql) after V23. Use matching client, API and backup builds. V25 closes pre-upgrade requests and records current coverage. Request fresh approvals after migration. In addition to the snapshot transfer privileges below, existing lab installations need this grant.

```sql
GRANT UPDATE(recovery_required,continuity,recovery_request,recovery_exercise,recovery_schedule) ON project TO delivery_api;
GRANT EXECUTE ON FUNCTION recovery_sweep(uuid) TO delivery_api;
```

- A customer selects enrolled devices from their own organization by independently verified fingerprint. The API checks active membership and device status, excludes the owner and counts distinct subjects from the owner's issuer. The signed plan binds the project, owner relationship, holder device, receiver public key, and each environment's roster and threshold.
- The Flutter or CLI owner creates a fresh encrypted standby for each publication. Each environment adds a separate encryption layer, with threshold parts protected for the selected devices. Every environment is required because a set spans all of them. The server checks signed successor packets against all resulting heads, environments and distribution versions in the writing transaction. Publication rolls back if coverage fails. A pending governed batch carries its proposed coverage and leaves current coverage untouched until publication. Clients without coverage support cannot write protected projects.
- The [continuity API](core/src/main/java/io/envarin/server/ContinuityResource.java) accepts separate exercise, live restore and policy replacement requests. Custodian contributions are dual signed and bound to the standby, purpose, random request ID, expiry and device. A policy change approval authorizes the current owner to configure a replacement. It supplies no recovery part. Requests expire in 15 minutes and are invalidated on coverage updates. Only a live quorum can execute the signed device handoff. The recovered project requires reactivation before writes resume.
- Keep the customer card and both passwords off the service. An exercise uses real recovery material and checks the signed current heads locally. The server validates a standby signature and retains the most recent receipt. This demonstrates key possession. The client performs the content checks. The permanent project stream commits to coverage, request, contribution and exercise evidence. The customer witness signs its observed history. Verify the archive and match the exercise proof before reporting independent coverage.
- The active holder can PUT `{"days":30,"startNow":true}` to `/v1/continuity/{project}/schedule`. The interval is 1–365 days per project. To turn scheduling off, use zero days and false. The review poller checks due projects every 60 seconds by default. It skips locked projects, archived projects, projects without coverage and active requests. Missed attempts retry daily. Successful completion restarts the interval. Scheduling opens a 15-minute challenge. The owner and custodians must still complete the exercise together. No notifications are sent.
- Use the Flutter lab below to test automatic renewal, stale and duplicate contributions, environment addition with quorum, device revocation, restoration and blocked writes. Use the [database recovery guide](recovery/README.md) for a separate database loss exercise.

### Owner device replacement

The matching Flutter client can prepare a customer-held project recovery kit. Use a disposable project and the same active owner membership. The V25 lab grants the API role these additional column privileges. Apply the same permissions to an existing lab role before using the feature.

```sql
GRANT UPDATE(holder) ON config_set TO delivery_api;
GRANT UPDATE(owner_device) ON project_environment TO delivery_api;
GRANT UPDATE(retired_at) ON agent_job TO delivery_api;
```

- `GET /v1/sets/recovery/{project}/inventory` lets the existing owner device compare an offline kit against head digests and distribution versions. Mixed holders fail closed.
- The replacement enrolls using normal relationship and device proofs. `POST /v1/sets/recovery/{project}/check` and `POST /v1/sets/recovery/{project}/restore` take only the signed transfer containing sealed revisions, sealed policies and routing metadata. Keep vaults, archives, parts and passwords local. Both operations require the original membership. The prior holder signs the exact successor, both device fingerprints, project, ordered set digests and policy digests. The server verifies both signatures from each signing device, checks full coverage, version, suite and parent links and repeats the checks inside the restore transaction. The original device may already be revoked.
- On restore, old grants and invitations close, pending owner changes become stale, provisioning seeds reset and automation and witness access retire. Each new revision and route revocation uses the existing audit stream. The response names prior eligible invitation IDs for manual reauthorization only. Old versions, exceptional access and per-invitation overrides never confer access on new routes. A previous device holding other projects needs separate revocation.
- A transfer is a privileged recovery operation. The client checks that recovered documents match the originals after clearing Agent bindings. The server sees ciphertext and cannot independently prove plaintext equality or enforce offline custodian separation. Recovery uses the signed device handoff independently of ordinary change approvals. This is a snapshot experiment for test data and requires a fresh kit after changes.
- For a provider change alone, send `replaceSupplier` with an outgoing organization UUID on the existing environment invitation request. The transaction retires all of that supplier's routes in the environment and invites the new organization recipient. It preserves independent direct access. Service identities and external credentials need separate review and rotation.

Run `python3 examples/lab/flutter_check.py ../envarin` after building both projects to exercise replacement, stale and incomplete transfers, recovery after prior device revocation, replay rejection and explicit access reissue with local fixtures.

## Configuration sets

Follow the [configuration walkthrough](examples/lab/configuration.md) after provisioning a device. The [sets API](core/src/main/java/io/envarin/server/ConfigResource.java) checks the selected relationship and active device for each request. The [packet verifier](core/src/main/java/io/envarin/server/ConfigPacket.java) checks both signatures before storing data. [Flyway V4](migrations/V4__configuration_sets.sql) adds encrypted revisions, scoped grants and proposed replacements. The lab runtime role can append revisions and update the set head, grant revocation and proposal status.

The publishing client automatically renews eligible following shares after each published revision. Manual shares require reissue and pinned shares keep their selected revision. The server sees rights, proposal kind, timing, sizes and routing metadata. The owner client resolves configuration inheritance and validates proposed entry changes locally. The automated lab exercises the full workflow and checks configuration and event rows for synthetic plaintext markers.

### Supplier proposals in Flutter

The connected client uses the existing encrypted replacement protocol. The matching API uses schema V27. A write permission covers a kind within a set and environment. Use a separate set to isolate a single allowed entry.

- `GET /v1/sets/sent/{invite}` returns the latest 100 proposal statuses for the active recipient relationship and device. It includes the review state, vote totals and required counts for this environment, plus the exact published revision and time when applied. It omits encrypted views, replacement content, reviewer names and notes.
- `GET /v1/sets/{set}/proposals` lists pending proposals for the holder, including the grant, environment, stale flag and any pending change ID. Inspection verifies the current invitation and grant. The owner client verifies the signed proposal locally.
- `PUT /v1/sets/{set}/proposals/{proposal}` submits the signed affected revisions. The server checks the supplier environment and grant again and evaluates publication rules excluding the proposer and owner from review. A pending review blocks another application or direct rejection of that proposal. Only publication advances the revision and triggers automatic grant renewal.
- Run `python3 examples/lab/flutter_check.py ../envarin` to exercise this workflow with disposable accounts.

### Supplier deployment reports

Apply [V26](migrations/V26__supplier_deployments.sql) after V25. Upgrade the clients, server and recovery tools together. Replace any previous table-wide insert permission on the API role as shown in the lab.

```sql
REVOKE INSERT, UPDATE ON config_export FROM delivery_api;
GRANT SELECT, INSERT(id,set_id,revision,environment_id,device_id,format,grant_id) ON config_export TO delivery_api;
GRANT EXECUTE ON FUNCTION confirm_deployment(uuid,uuid,uuid,jsonb) TO delivery_api;
```

- The opt-in signed right `deployment.confirm` requires `export`, `config.read` and `secret.read`. No grant is upgraded implicitly.
- `POST /v1/sets/{set}/exports/{revision}/{env}/{format}/{invite}/{grant}` records the successful client handoff against that exact live grant. The existing route without a grant remains available. Legacy and owner exports cannot receive supplier confirmations.
- `GET /v1/sets/{set}/handoffs/{env}/{revision}/{grant}` lists the 20 latest receipts for this recipient device on that current grant. Append `/{receipt}` and POST the device signature to confirm once. The server verifies the selected relationship, live access, head, format and signature before committing a time and audit event. The API validates the signature. Restrict direct SQL access to the API role accordingly.
- The delivery summary includes the latest `supplier` event. Shared history includes `confirmed` for the matching revision and environment. These are server summaries of operator reports. Neither file persistence nor runtime state can be inferred from them. No file contents or names are submitted.

## Shared sets and individual references

Follow the [reference walkthrough](examples/lab/references.md) for aliases, whole-set imports, explicit secret selection and per-environment defaults. The holder resolves the encrypted graph locally. The server verifies all head digests and both signatures before saving the changed revisions in a single transaction. Use matching client and server checkouts for edits and proposal approvals.

## Change management

Follow the [approval walkthrough](examples/lab/changes.md) for per-environment rules, encrypted commit messages, reviewer enrollment and rollback. A live dependency can trigger a stricter consumer requirement. [Flyway V6](migrations/V6__configuration_changes.sql) and the [change control service](core/src/main/java/io/envarin/server/ChangeControl.java) keep the entire signed batch pending until it satisfies each applicable review policy.

## Typed configuration and deployment readiness

Follow the [schema walkthrough](examples/lab/schemas.md) to import application requirements and tighten limits by project and environment. The owner device validates the resolved snapshot. The server verifies the signed decision against the encrypted revision before accepting a new release.

## Independent audit witnessing

Follow the [witness walkthrough](examples/lab/audit.md) to grant a separate observer access to a project stream, retain signed history and verify continuity offline. The [retention lab](examples/lab/audit.md#retention-and-legal-holds) exercises signed per-environment policies, holds, expiration and archive checks.

## Customer-operated Agent

Follow the [Agent walkthrough](examples/lab/agent.md) to check approval signatures and local checkpoints, validate published configurations, preview incoming contracts and refresh one CI authorization with a scoped Keycloak service account.

The [redistribution mode](examples/lab/agent.md#unattended-redistribution) renews explicitly delegated shares using a separate customer-operated Agent. It uses the existing Agent workload scope and signed policy-bound mandates.

For the connected Flutter **Agents** and **Secret rotation** pages, apply [V20](migrations/V20__agent_heartbeat.sql) and [V21](migrations/V21__rotation_exchange.sql) after V19. Update the API role as in the lab.

```sql
GRANT SELECT, INSERT, UPDATE(revision,issued,packet) ON agent_heartbeat TO delivery_api;
GRANT SELECT, INSERT, UPDATE(revision,issued,report,request) ON rotation_exchange TO delivery_api;
```

Deploy matching clients and Agent binaries. An active Agent can post a signed check-in for its own current job. Only the set owner can read health for the selected environment. Validation evidence remains separate from liveness. The [rotation exchange](examples/lab/rotation.md#connected-rotation-controls) holds the latest encrypted report and one pending owner request per assignment. Both tables are transient and excluded from [backups](recovery/README.md).

## Independent verifier monitoring

Apply [V22](migrations/V22__verification_monitor.sql) after V21 before deploying the updated attestation API. Give the application role access to the bounded telemetry table.

```sql
GRANT SELECT, INSERT, UPDATE(events,health) ON trust_monitor TO delivery_api;
```

Use matching recovery tools and Flutter, CLI, verifier and relay builds. See the [attested Flutter lab](federation/README.md#attested-flutter-recovery-check) for an isolated end-to-end check.

## CI/CD schema submissions

Follow the [pipeline walkthrough](examples/lab/pipeline.md) for a dedicated Keycloak service account, encrypted build submissions, compatibility checks, owner approval and deployment readiness. The lab includes a separate lab-schema service identity.

## Workload releases and verification

Follow the [deployment walkthrough](examples/lab/deployment.md) for exports, environment injection and private reports. The [release API](core/src/main/java/io/envarin/server/ReleaseResource.java) uses a dedicated Keycloak service account and a separately pinned workload key. [Flyway V5](migrations/V5__configuration_releases.sql) stores encrypted releases, one-use challenges, encrypted reports and export metadata. The server sees scope IDs and times. The owner checks signatures and opens the results locally. The earlier delivery fixture below remains a separate interoperability test.

## Delivery API

`/v1/projects/{project}/environments/{environment}/deliveries/{slot}`

Use UUIDs for all three path parameters. Send an access token in `Authorization: Bearer <token>` and exactly one lowercase relationship UUID in `X-Envarin-Relationship`. A slot is a pre-authorized destination for one immutable bundle. There is no implicit relationship or grant.

| Method | OAuth scope and current grant | Result |
|---|---|---|
| PUT | `envarin.publish` and `publish` | Send a JSON transcript, up to 512 KiB. Returns 201 on first publication and 409 for a second valid write. |
| GET | `envarin.consume` and `consume` | Returns the original JSON bytes with `Cache-Control: no-store`, or 404 for an authorized empty slot. |

A missing or invalid token yields 401. Invalid relationship selection yields 400. A failed grant or scope check yields 403 even for an unknown slot. The API rejects oversized bodies with 413 and invalid transcript evidence with 422.

[Quarkus OIDC](https://quarkus.io/guides/security-oidc-bearer-token-authentication/) verifies RS256 access tokens against the configured issuer and `envarin-api` audience. The [resource](core/src/main/java/io/envarin/server/DeliveryResource.java) requires the exact issuer, subject, authorized client (`azp`), action, project, environment, slot and relationship. The database checks expiry, revocation and slot status on every request. A transaction holds shared locks through the decision and the event insert. Revocation takes effect for subsequent requests after commit. Already delivered copies and previously issued tokens have their own lifetimes.

Interactive callers also need a valid selection for this exact access token. The [membership policy](core/src/main/java/io/envarin/server/MemberAccess.java) checks the selected relationship and active device on each delivery. A direct membership remains independent of a suspended partner. Machine credentials cannot use the interactive endpoints.

## Protocol boundary

The [schema](core/src/main/resources/protocol/transcript-v1.schema.json) and [fixture](core/src/test/resources/protocol/transcript-v1.json) are copied unchanged from client commit [38e1a9b](https://github.com/Envarin/envarin/tree/38e1a9b7e4d24f7285578df94e8a354b038c30634d0eab4ac2a9a2cb2ed76e4f/protocol). Update them together with the pin checks and compatibility tests when adopting a new profile.

The [Java verifier](core/src/main/java/io/envarin/server/Transcript.java) implements the closed [restricted-grant v1 encoding](https://github.com/Envarin/envarin/blob/38e1a9b7e4d24f7285578df94e8a354b038c30634d0eab4ac2a9a2cb2ed76e4f/protocol/wire.md). It checks both pinned identity fingerprints, five Ed25519 signatures, the store receipt, exact record order and the fixed grant scope. Only public evidence is checked. An authorized publisher could still submit unusable encrypted content. The recipient must authenticate the ciphertext and verify a separately trusted receipt.

The signed synthetic store includes staging and production records together. The deployment receives the entire encrypted fixture, with decryption rights for one production revision and one comparison result. Slot authorization controls access to the whole bundle. The routing UUIDs are database metadata outside the signed profile. Real per-environment releases need signed routing context, independently distributed pins and checkpoints, and recipient-specific bundles. The separate dual-signature standby protocol is outside this API.

## Configuration and trust assumptions

See [application.properties](core/src/main/resources/application.properties) for settings. Run the packaged JVM application with `java -jar target/quarkus-app/quarkus-run.jar` after configuring the following variables.

| Variable | Purpose |
|---|---|
| `ENVARIN_ISSUER` | Exact Keycloak realm issuer URL used for discovery and token verification |
| `ENVARIN_JDBC_URL`, `ENVARIN_DB_USER`, `ENVARIN_DB_PASSWORD` | PostgreSQL request connection |
| `QUARKUS_FLYWAY_USERNAME`, `QUARKUS_FLYWAY_PASSWORD` | Separate migration account for initial setup |
| `QUARKUS_FLYWAY_MIGRATE_AT_START` | Set to `false` for the request process after migration |
| `QUARKUS_HTTP_PORT` | HTTP port on loopback, default 8080 |

The example uses [Keycloak realm import with environment placeholders](https://www.keycloak.org/server/importExport) and [Flyway](https://quarkus.io/guides/flyway). The baseline regression fixtures provision slots and grants directly through SQL. The [administration workflow](examples/lab/administration.md) uses authenticated API operations. The runtime role can read policy, insert and read deliveries and append events. A constrained marker column permits PostgreSQL row locking without permission to change grant fields. The application does not need Keycloak administrator credentials.

The server sees public keys, signatures, test scope labels, relationship and service identifiers, timing, sizes and ciphertext. Operational events contain the selected route, actor, action and outcome. They cover processed grant decisions. Authentication failures and requests rejected before the resource method are outside that table. The project audit witness covers project administration events. Standalone delivery-slot events remain outside this stream.

This is a loopback development deployment using HTTP, temporary credentials and a trusted controller. Delegated approval, hardware attestation, production TLS, backup expiry, continuous replication and independent security review remain open.

## Managed distribution and contact labels

Apply [V19](migrations/V19__distribution.sql) and use matching clients. Update the runtime role using the grants in [the lab launcher](examples/lab/run.py) for device labels, contact aliases, distribution event reads and the distribution recording function. The application role must not modify the distribution log directly. Start a new backup chain after migration. Keep older archives with the matching recovery tool and schema.

Owner device clients manage encrypted environment rules at `/v1/sets/distribution/{env}`. The per-grant owner receipt at `/v1/sets/{set}/continuations/{grant}` is available only through the current holder and a live invitation. Managed writes submit both view and receipt to the existing share endpoint. Signed grant replacement, automatic delivery, pinning and partial-export checks are exercised by `python3 examples/lab/flutter_check.py ../envarin`.

Display names and client IDs on the review queue are informational. They do not replace the target or change the signed snapshot. Contact search is scoped to an owner’s organization and accepted contacts. Owner-specific organization aliases and device labels are plaintext metadata. Configuration key names, set titles and approval lists remain encrypted.
