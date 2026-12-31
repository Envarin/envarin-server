# Recover an Envarin PostgreSQL database

This offline proof of concept uses PostgreSQL 17, the Envarin schema at migration V27, Python 3, `psql` and a matching native `envarin-device`. Use synthetic data. Run from the server checkout. The normal Quarkus service and Keycloak are unnecessary for restoration.

This guide documents the single-device format. See [managed backups](managed.md) for threshold recovery, scheduling and expiration.

V27 rebuilds notifications from current authorization and workflow data. The backup omits preferences, read and snooze records and route leases. The target must have all three tables empty. Keep optional delivery workers stopped during restoration, then provision fresh routes. Each user must opt in again. Existing tasks can appear unread.

V26 preserves supplier export grants and signed deployment reports. Earlier exports keep null grant and confirmation fields, preserving their audit commitments. Run `python3 examples/lab/invitation_lifetimes.py` to check legacy evidence across migration and restoration.

V25 persists the exercise interval, deadline and retry time across restore. Use V27 for protected backups. The backup verifier compares the current capsule with the latest witnessed coverage commitment. Pending approvals are discarded. A protected V24 archive restored directly to V25 gets a new coverage event after the historical head has been verified. Obtain a fresh witness checkpoint before the next backup.

V24 stores the customer recovery plan, sealed standby and exercise receipt with the project. The restore verifies the full archive, then discards pending custodian requests before commit. Start a fresh request after a database restore. Keep the offline customer card and both passwords separately. The database backup alone cannot replace the owner's device.

V23 adds invitation terms. Restore requires the enabled invitation lifetime trigger. Existing invitation rows from older archives receive null terms and retain their original expiry. An accepted invitation retains its stored access deadline across restore.

V22 adds transient verifier history and signed certificate snapshots. Recovery requires an empty monitor table and waits for fresh verification to repopulate it. Policy transitions remain in witnessed history.

V20 and V21 add transient Agent check-ins, rotation reports and pending requests. Restoring a backup never resubmits pending requests. Accepted operations and early schedules live in the encrypted rotation journal. Compare the restored journal with the Agent’s local checkpoint and actual provider state before restarting a watcher. Use the updated tools and V25 schema on capture and restore. The existing `postgres-v19/1` archive format and V19 chains remain valid. The restored health view waits for a new check-in from each Agent.

V19 includes organization aliases, device labels and permanent distribution events. The restore check compares these events with the witnessed stream and retains older grant revocations. Start a new chain after applying V19 and retain the V18 checkout for older archives.

V18 requires the governed scheduler function on both capture and restore, even though V17 has the same tables. It preserves the public roster, signed wave permits, embedded observations, signed fleet catalog, pre-authorized stages, wave releases, pauses, controls, permanent trust policies, OS update stages, promotions, suspensions and replacements in the witnessed history. Pending quotes, tickets and the last successful observation in `trust_seen` are transient. After restore the server waits for fresh proof of promoted fleet members before releasing another wave. Pause active rollouts before planned maintenance. Back up the independent controller checkpoint directory, signing keys, verifier markers and customer policies separately. Compare the latest authorized range and plan with witnessed releases before resuming. Investigate any discrepancy. An issued permit may still be in transit or may already have activated a device. Never clear a controller checkpoint to retry. Obtain a fresh request and new approvals after a head change. The server computes each silence deadline from the original enrollment time. Overdue identities immediately lose access and the monitor records their suspension. Plan to replace those devices and reissue affected grants before restarting deployments. Staging preserves the previous silence deadline and cannot extend the signed update cutoff. Protect the customer verifier inventory, promotion markers, signer, signed baselines and manufacturer roots separately. Reconcile them against the witnessed stream and refresh CRLs before restoring traffic. Start a new chain after migrating. Restore older archives using their matching checkout and empty schema. Retain the old tools and independent receipts until the new backup has passed a restoration exercise.

## Run the drill

```sh
python3 -m unittest discover -s recovery
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

The [drill](../examples/lab/recovery_drill.py) takes an encrypted base, lets the [owner and independent witness](../examples/lab/witness.dart) authorize expiration and revoke a reader, then records an incremental checkpoint. It also revokes a delivery grant outside the project feed. It tests changed ciphertext, a reordered chain, a stale base, an occupied target and a database that changes an imported row. It checks that a successful restore preserves the denials, omits the expired source rows, clears login selections and can append another audit event. The two deliberately rejected target transactions may print PostgreSQL errors. The isolated databases disappear with the lab.

## Establish independent custody

1. Follow `protocol/backup-v1.md` in the client checkout to build the device and create a dedicated recovery vault. Keep an independently recoverable copy of the encrypted vault and separate access to its credentials. The backup packages alone do not contain the recovery private key.
2. Select a unique installation UUID. Record it and the recovery device fingerprint in an external customer-controlled register. Set up [independent witnesses](../examples/lab/audit.md) for every project, including archived projects. Authenticate their pins and retention authorities independently.
3. Configure libpq on the trusted recovery host. The examples use PostgreSQL service names. Keep credentials outside command arguments. The source role needs read access to application tables and the audit stream. The destination role must own the freshly migrated tables. Keep the application role separate. Use a trusted local connection or an authenticated encrypted connection. Protect the host, temporary storage and database logs as sensitive. The process handles operational metadata and existing configuration ciphertext.
4. Use new output paths outside the checkout. Record each returned `checkpoint` digest independently of the files. Preserve the corresponding signed witness archives in protected storage. Keep every predecessor until a replacement chain has passed a restore drill. Serialize captures and updates to the external register.

## Capture

Quiesce writes and scheduled observers, run one final observation for each project and copy the resulting JSONL archives. Capture reads a consistent snapshot and requires each project stream to match its signed archive exactly. There must be at least one project. Another pulse or a new operation between observation and capture requires a fresh observation. Resume normal operations after capture.

The following Bash examples use variables supplied by the operator. Repeat the three-argument `--witness` option for each project. `WITNESS_FILE` points to the specific verified snapshot. The tool prompts for the recovery device password or reads one line of private standard input.

```bash
common=(--device "$CLIENT/target/release/envarin-device" --deployment "$INSTALLATION" --pin "$RECOVERY_PIN")
vault=(--vault "$RECOVERY_DIR" --label custodian)
export PGSERVICE=envarin_source
python3 recovery/recover.py base "${common[@]}" "${vault[@]}" \
  --witness "$PROJECT" "$WITNESS_PIN" "$WITNESS_FILE" --output "$STORE/base.enc"
```

Enter the resulting digest in the independent register. For the next capture, update the witness paths and take the latest digest from that register. List all previous packages in order. Each incremental file depends on the preceding chain.

```bash
python3 recovery/recover.py advance "${common[@]}" "${vault[@]}" \
  --witness "$PROJECT" "$WITNESS_PIN" "$WITNESS_FILE" \
  --chain "$STORE/base.enc" --latest "$BASE_DIGEST" --output "$STORE/change-1.enc"
```

The recovery device encrypts and dual-signs each package. Incremental files hold removed row fingerprints, added rows and witness receipts. The tool rejects loss of prior terminal denials, policy or revision history and unexplained disappearance of administration events. It checks the current configuration heads against the witness to prevent an old revision from reinstating an Agent. Project audit coverage excludes some identity and delivery operations. The trusted database snapshot and recovery signer supply those changes.

Capture after revocation, suspension, expiration, hold changes and other important decisions. A change that never reached a recovery checkpoint cannot be reconstructed by this tool. There is no continuous replication.

## Verify and restore

First obtain the latest registered digest and the associated evidence independently of backup storage. Public verification needs neither database access nor a vault. It verifies package signatures, deployment, signer, predecessor order and the latest digest. It does not test decryption or database compatibility.

```bash
chain=(--chain "$STORE/base.enc" "$STORE/change-1.enc" --latest "$LATEST_DIGEST")
python3 recovery/recover.py verify "${common[@]}" "${chain[@]}"
```

Use a new isolated PostgreSQL database. Apply the same trusted V1–V27 migrations and keep the API disconnected. The target must have empty application tables. The command never truncates an existing database. Compare with the most recent independent project evidence before proceeding. If newer decisions exist, obtain the matching recovery chain. Do not select an older digest to bypass a rejection.

```bash
PGSERVICE=envarin_isolated_target python3 recovery/recover.py restore \
  "${common[@]}" "${vault[@]}" "${chain[@]}" \
  --witness "$PROJECT" "$WITNESS_PIN" "$WITNESS_FILE"
```

The witness age limit defaults to 300 seconds. Set `--max-age SECONDS` according to the customer's recovery window when working offline. A longer window increases exposure to unobserved changes. Check for superseding evidence independently even when the age check passes.

Restore verifies the chain, decrypts and applies the changes in memory, then checks the exact latest witness receipts and project heads. Only the resulting rows are inserted. Authorized expirations retain their compact commitments. Revocations, suspensions, archived projects, holds and absolute expiry times carry forward. Old login selections, selection challenges and outstanding report challenges are excluded. The import uses fixed table names and data records. It never executes a backup-supplied SQL dump.

One transaction locks the destination, checks emptiness, suspends only the audit append trigger during import, resets identity counters and reenables the trigger. It compares all imported rows and the reconstructed audit streams before committing. A mismatch aborts the transaction.

`restored-offline` leaves the application stopped. Confirm current Keycloak identities, outstanding revocations, migration state, clocks and least-privilege database grants separately. Reconcile any changes since the latest capture. Require fresh login and a successful independent observation of the recovered stream before routing traffic. Keep only one writer active. A failed or uncertain restoration stays isolated.

## Boundaries

- This version handles a single installation with V27 application tables. Keycloak, database roles, grants, application binaries, customer vaults, witness files, external receipts and deployment infrastructure require separate recovery plans.
- The trusted register establishes freshness. Replacing it and all independent archives with older copies can conceal rollback. An unsigned change outside the witnessed stream depends on capture by the customer-operated recovery process.
- The tool holds the reconstructed state in memory. The native device accepts up to 32 MiB of plaintext package input and 45 MiB of sealed input. The project witness has its own 64 MiB limit. Large installations need a streaming design.
- Old encrypted packages can still contain previously retained evidence. Restore removes expired rows from the effective state. The managed format adds backup holds, approved expiration and multi-administrator recovery. Storage replicas, media destruction and key rotation remain separate work.
