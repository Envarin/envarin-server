# Managed backup and threshold recovery

The experimental [manager](managed.py) uses the matching Rust device from the client checkout. Run it from the server root. Read the [database preparation and trust boundaries](README.md) first. Use synthetic data, PostgreSQL 17 and the V11 application schema. Version 1 archives retain their existing single-device workflow. Start a new version 2 chain to enable threshold custody.

## Provision independent roles

Use a separate member vault for the writer, exercise host, restoration host and **each administrator**. The writer needs read-only access to the source. The two destination hosts need separate, empty, isolated migrated databases. Each must own the relevant tables on its own target. Administrators need no database access. Use the client identity commands in `protocol/backup-v1.md` for each vault. Confirm each device fingerprint independently. Export its public contact locally.

```bash
python3 recovery/managed.py contact --device "$DEVICE" --vault "$VAULT" \
  --label "$LABEL" --pin "$DEVICE_PIN" > contact.json
```

Assemble the following protected JSON configuration. Replace each contact placeholder with the corresponding JSON object. Use a unique verified organization person UUID for each administrator. The offline roster relies on the customer to map real people to UUIDs. A device, signing key or person may appear only once. The threshold must be between two and the roster size, up to twelve administrators. The same threshold governs recovery, exercises and backup expiration.

```json
{
  "deployment": "11111111-1111-4111-8111-111111111111",
  "policy": {
    "threshold": 2,
    "writer": "WRITER_CONTACT",
    "restore": "RESTORE_CONTACT",
    "exercise": "EXERCISE_CONTACT",
    "admins": [
      {"person":"22222222-2222-4222-8222-222222222222","device":"FIRST_CONTACT"},
      {"person":"33333333-3333-4333-8333-333333333333","device":"SECOND_CONTACT"},
      {"person":"44444444-4444-4444-8444-444444444444","device":"THIRD_CONTACT"}
    ]
  },
  "store": "/backup/envarin",
  "register": "/customer/backup-register",
  "witnesses": [
    {"project":"55555555-5555-4555-8555-555555555555","pin":"WITNESS_PIN","archive":"/witness/project.jsonl"}
  ],
  "backup_seconds": 3600,
  "exercise_seconds": 604800,
  "full_every": 24,
  "max_age": 300,
  "retention_seconds": 7776000,
  "hold_backups": true
}
```

These example intervals give hourly captures, a new full after 24 packages and weekly restore exercises. Each package has a 90-day minimum retention. The explicit hold prevents deletion. Omitting the retention period keeps the chain indefinitely. Configure a separate witness for every project. Keep the roster identical on the different hosts. Changing the roster, threshold or a role key requires a new protected register and full chain. Keep the old quorum available until prior backups have been retired.

Create both directories beforehand. Place the encrypted store and the protected customer register under separate administrative control. The register contains sensitive witness metadata, an encrypted writer catalog, requests, encrypted contributions and results. The lab uses a shared POSIX filesystem supporting exclusive locks, hard links and atomic renames. Protect it against unauthorized changes, deletion and rollback. Preserve it separately with the local policy and the latest checkpoint digest. A process with unrestricted register or storage access can disrupt the workflow. Enforce role permissions outside this prototype. Keep each private vault on its own host.

## Schedule captures and exercises

Use Bash arrays on each host to set the applicable local paths. The device reads its password through a hidden prompt or a single line of private standard input.

```bash
control=(python3 recovery/managed.py)
common=(--config "$CONFIG" --device "$DEVICE")
local_device=(--vault "$VAULT" --label "$LABEL")
PGSERVICE=envarin_source "${control[@]}" init "${common[@]}" "${local_device[@]}"
```

Only the writer runs `init`. It must have a matching fresh witness view and empty storage. Save each returned checkpoint digest independently. Configure the [example cron entries](managed.cron.example) on the appropriate hosts. These are polling jobs. The register persists when the next capture or exercise becomes due. Missed intervals cause one catch-up run. No host scheduler is installed by the lab.

- **Capture** verifies the previous packages and writer catalog. It compares current database state to every signed witness view, then publishes a new immutable package. The writer can detect changes using fingerprints and audit metadata without decrypting an old package. Keep witness observations running. A concurrent change can cause capture to fail safely. Retry with a consistent fresh view. Monitor failures and checkpoint age.
- **Exercise** creates a request on the first due run and reports `awaiting-approval`. Later runs recheck contributions for that exact checkpoint even if a newer backup has arrived. Once approved, the exercise host imports into its isolated database, compares all rows and audit streams and rolls back the transaction. Only a successful run advances the schedule. The exercise host sees reconstructed database metadata, so protect it as a recovery host. Approval is valid for up to 24 hours. An expired request needs new contributions.
- **Status** reports the current digest, backup age, due flags, previous exercise time and pending request. Send the JSON output to independent monitoring. Alert if a due flag persists or a scheduled process fails. A pending request is not a successful exercise.
- **Verify** checks the complete active encrypted chain against an independent digest without any private credential.

```bash
"${control[@]}" status "${common[@]}"
"${control[@]}" verify "${common[@]}" --latest "$LATEST"
```

## Approve and restore

A recovery operator creates a request for the independently authenticated current digest. Keep writes and further captures paused during an actual restore. Confirm the latest independent evidence as described in the [recovery guide](README.md).

```bash
"${control[@]}" request "${common[@]}" --latest "$LATEST"
```

Each administrator independently checks the request ID, checkpoint, purpose, trusted roster and destination. Use the pending exercise checkpoint for an exercise. Run on the administrator's own host with `PURPOSE` set to `restore` or `exercise`.

```bash
"${control[@]}" approve "${common[@]}" "${local_device[@]}" \
  --person "$PERSON" --purpose "$PURPOSE" --request "$REQUEST" --latest "$CHECKPOINT"
```

No administrator password goes to the scheduler. A contribution can only be opened by the destination assigned to its purpose. A real restore uses a separate request and vault.

```bash
PGSERVICE=envarin_isolated_target "${control[@]}" restore "${common[@]}" \
  "${local_device[@]}" --request "$REQUEST" --latest "$LATEST"
```

A restore requires the exact independent witness evidence for the current checkpoint. Exercises use the private captured witness copies, with an additional 24 hours of age allowance. A failed operation after request consumption requires fresh approvals. An offline restore never starts the service. Carry out the post-restore checks in the recovery guide.

## Expire a closed generation

Expiration is explicit and destructive. Keep `hold_backups` true unless the customer authorizes expiration. A current environment hold protects the entire managed generation. Quiesce lifecycle changes and refresh all witnesses before expiration. Apply any additional investigation holds externally. The tool checks the original and current retention minima, dependencies, active holds and the most recent successful exercise of the current generation. It refuses to expire the active chain or an intermediate package.

Set `OLD` to the final checkpoint of the closed generation. Submit a separate request, collect distinct expiration signatures, then execute it from the authorized storage host.

```bash
expiry=(--latest "$LATEST" --retire "$OLD")
"${control[@]}" expire-request "${common[@]}" "${expiry[@]}"
# Each administrator signs on their own host
"${control[@]}" approve "${common[@]}" "${local_device[@]}" "${expiry[@]}" \
  --purpose expire --request "$REQUEST" --person "$PERSON"
# Storage operator
"${control[@]}" expire "${common[@]}" "${expiry[@]}" --request "$REQUEST"
```

Expiration votes contain no recovery shares. The manager removes the closed chain's local encrypted packages, catalogs and saved witness copies. It retains checkpoint metadata, approvals and the outcome. Multi-file removal is not atomic. Investigate a consumed request without a result before taking further action. Independently retained archives, storage replicas and third-party copies have separate lifetimes.

## Exercise the implementation

Run `python3 -m unittest discover -s recovery` and the [full disposable lab](README.md#run-the-drill). The [managed drill](../examples/lab/managed_drill.py) uses real independent vaults, a two-of-three policy, accelerated due times and isolated PostgreSQL targets. No customer data or permanent scheduled jobs are involved.
