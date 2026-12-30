# Independent audit witness

Use matching client and server checkouts and synthetic data only. With the [lab prerequisites](administration.md) installed, run the disposable integration scenario from the server checkout.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

The [witness scenario](witness.dart) runs with a separate Keycloak service account and vault. It tests project isolation, separation from CI and Agent permissions, checkpoint continuity, offline verification, reader revocation and rejection of altered, incomplete and older archives. The [test controller](administration.py) temporarily changes an original administration event and an approval threshold in the disposable database. Each change must prevent the next checkpoint. The [validation Agent test](agent.dart) also requires independent evidence for a new set revision.

## Interactive setup

Start the [administration workspace](administration.md) and create a project. The terminal prints the temporary path to the lab-witness service secret. In the connected project owner CLI, run these commands with the project UUID.

```text
witness-add PROJECT lab-witness 00000000-0000-4000-8000-000000000008
audit-head PROJECT
```

Keep the reader ID. Transfer the height and root through an independent channel. In the client checkout follow `protocol/audit-v1.md` to build the binaries and create a separate witness vault with device label `observer`. Record the public key pin independently. Use the exact workspace issuer and API origin.

```sh
./scripts/agent.sh witness-init .poc/witness observer ISSUER API lab-witness PROJECT HEIGHT ROOT
./scripts/agent.sh witness-once .poc/witness observer ISSUER API lab-witness PROJECT
./scripts/agent.sh audit-verify PROJECT .poc/witness/audit-observer-PROJECT.jsonl PIN 300
```

The init command prompts for the device password. Observation requires that password and the lab-witness secret. Offline verification requires neither. Preserve a verified copy outside the witness host. Make a change, repeat the observation and append the previous archive and its pin to the verification command to check continuity. Use `witness-watch` in place of `witness-once` for repeated scans. Use `witness-revoke PROJECT READER` in the owner CLI to stop API access.

## Connected owner dashboard

The Flutter **Audit & compliance** page reads the project head and current reader assignments under the selected owner relationship. GET `/v1/audit/{project}/history/{after}/{through}` uses the same bounded metadata projection as the witness stream. It requires project ownership on each page. The customer witness still needs its own service authorization for `events` and `pulse`. No witness credential, archive, signing key or downloaded package is submitted to the history endpoint.

Run the connected check from the server checkout after building Quarkus.

```sh
./mvnw -q verify
python3 -B examples/lab/flutter_check.py ../envarin
```

The check denies a non-owner access to history and denies an interactive owner access to the witness feed. It creates a separate witness vault, observes a real multi-page stream, compares the receipt locally, rejects a bad pin and changed package, verifies an exported package offline and confirms that reader revocation leaves the earlier checkpoint valid. The revocation itself is outside that checkpoint.

## What is committed

[Migration V10](../../migrations/V10__project_audit.sql) backfills existing project events in source sequence order and installs a transactional insert trigger. The trigger serializes positions per project, links to the original event, and advances the project head. Unknown event types abort the transaction until explicitly scoped. The migration can only anchor evidence present at upgrade time.

The read view rebuilds the frame from the source event and hashes selected immutable supporting fields. These include encrypted revision packets, approval settings, submitted changes, signed votes, published releases, CI packets, shared grants, export metadata and witness assignments. A later revocation is a separate event. The stream excludes organization-only activity and the older standalone delivery-slot log. Keep the PostgreSQL JSONB representation stable across migrations and test continuity before upgrading. The V11 extension keeps the original chain links when selected administration events expire.

[AuditResource](../../core/src/main/java/io/envarin/server/AuditResource.java) limits reader management to the project owner. The service client needs the API audience, `envarin.audit` scope and a current project assignment matching issuer, client and subject. POST to `/v1/audit/{project}/pulse/{nonce}` appends a random challenge and returns the fixed endpoint for a scan. GET from `/v1/audit/{project}/events/{after}/{through}` returns up to 32 events per page. The reader can see pseudonymous activity metadata. It receives no raw identity, configuration, vote or message payloads.

Grant the runtime role SELECT on audit_cursor, audit_stream and audit_retention, EXECUTE on audit_decide(jsonb) and SELECT, INSERT and UPDATE(revoked_at) on audit_reader as in the [lab bootstrap](run.py). The role has no write grant on the chain or cursor. Separate migration and runtime credentials. The witness verifies the full prefix and signs a new local copy. Running a witness on the same host as the service, as in this functional test, does not create an independent administrative trust boundary.

## Retention and legal holds

[Migration V11](../../migrations/V11__audit_retention.sql) adds a permanent control history, a per-environment state projection and a combined stream of live records, signed decisions and compact commitments. Apply it after V10. Use the matching client checkout and follow `protocol/audit-retention.md` there. Pin the owner device on all witnesses before the first decision. This lab uses one project authority device.

The owner CLI uses GET and POST on `/v1/audit/{project}/retention/{env}`. Only the enrolled environment owner device acting under the selected project owner relationship can manage retention. GET returns the current minimum days, active hold IDs, last decision ID and expired count. POST takes the signed control in `fields`. The API verifies both signatures against the enrolled device. PostgreSQL locks the project cursor, checks predecessor and time, and recomputes eligibility and the manifest from original source rows. It rejects a stale or conflicting decision with HTTP 409. Hold releases address individual hold IDs. An unset policy or any active hold blocks expiration.

The runtime role can execute the narrowly scoped database function. Signature and caller checks reside in Quarkus. Treat database credentials as privileged. A compromised database operator could still change data directly. An independently pinned witness rejects fabricated controls, unmatched commitments and changes to previously observed history. Keep recent external receipts so a rolled-back server can be detected.

The [lab controller](administration.py) inserts synthetic ten-day-old events into two environments. The [CLI scenario](witness.dart) sets a seven-day minimum in one environment, checks stale signatures and overlapping holds, and changes an eligible source between signing and execution to exercise transaction rollback. It checks that only two eligible events disappear, validates the copy saved by the owner, rejects unrelated or incomplete archives, and tests altered compact proofs. All of these operations use the disposable database. Regular test runs never age real events.

The test covers audit metadata only. The API does not delete encrypted configuration, releases, separate operating records, external archives or backups. After a restore, isolate the restored system until an independently retained current checkpoint and the recorded expirations have been reconciled. The [offline restore tool](../../recovery/README.md) reapplies changes captured in the encrypted recovery chain and checks the resulting stream against the witness.
