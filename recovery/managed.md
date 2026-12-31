# Managed backup and threshold recovery

The experimental [manager](managed.py) uses the matching Rust device from the client checkout. Run it from the server root. Read the [database preparation and trust boundaries](README.md) first. Use synthetic data, PostgreSQL 17 and the V27 application schema. A V19 chain continues through V27. Protected projects require a matching recovery commitment in the independent witness archive. The project exercise schedule and the database backup schedule run independently. Older invitations keep their effective expiry and the new optional terms default to null. Verification telemetry, Agent check-ins, rotation reports and pending requests are transient. Earlier schemas require a fresh chain. Version 1 archives retain their existing single-device workflow. Start a new version 2 chain to enable threshold custody.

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

These example intervals give hourly captures, a new full after 24 packages and weekly restore exercises. Each package has a 90-day minimum retention. The explicit hold prevents deletion. Omitting the retention period keeps the chain indefinitely. Configure a separate witness for every project. Keep the roster identical on the different hosts. Use the [key rotation workflow](#rotate-backup-keys) to change devices or raise the threshold. Keep the old quorum available until prior backups have been retired.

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

## Rotate backup keys

Manage one key policy per deployment. Set an optional top-level `rotation_seconds` (for example 7776000 for 90 days). The timer starts at initialization or activation. For a register created before this feature, the current capture timestamp is the starting point. Ordinary full and incremental captures preserve that start time.

Prepare the incoming devices independently. Add a top-level `successor` object to each host's protected config. Copy the complete current policy, including all public contacts, then edit that copy.

- Add `"epoch": 1` for the first transition. Increment by exactly one thereafter.
- Set `"suite": "aes256"` to retain the initial recipient algorithm or `"suite": "chacha20"` to migrate the HPKE envelopes. The latter is a one-way change in this profile. Payload encryption remains AES-256-GCM.
- Provision a fresh writer. To replace a custodian, substitute a verified person UUID and new device contact in `admins`. A returning person may retain their UUID with new keys. Preserve or increase the threshold. Assign fresh keys to any other changed role.
- Compare the entire ordered roster, role pins, suite and threshold through a separate authenticated channel. Never put private credentials in this file.

The existing capture poll starts a rotation when due. It returns `rotation-pending` and the request UUID. Captures pause until activation, including when a due rotation lacks a valid successor. Alert on overdue backups and pre-provision the next policy. During routine rotation the original quorum can still restore the active generation. Use `status` for the next deadline, current phase, eligible custodian count and quorum deficit. To start early, or after an incident, use the first command below.

Use the Bash variables from the scheduling section. `LATEST` is the independently confirmed **active** digest. Keep that value until activation. Each host uses its own vault and local copy of the public policy.

```bash
"${control[@]}" rotate "${common[@]}" --latest "$LATEST"
# Set ROTATION to the rotation request UUID, including for scheduled requests.
rotation=(--latest "$LATEST" --request "$ROTATION")
# Each current custodian
"${control[@]}" rotate-approve "${common[@]}" "${local_device[@]}" "${rotation[@]}" --person "$PERSON"
# Incoming writer
"${control[@]}" stage "${common[@]}" "${local_device[@]}" "${rotation[@]}"
# Independently confirm the checkpoint returned by stage on each host.
trial=("${rotation[@]}" --candidate "$CANDIDATE")
# Each incoming custodian
"${control[@]}" prove-approve "${common[@]}" "${local_device[@]}" "${trial[@]}" --person "$PERSON"
# Incoming exercise destination with an empty isolated database
PGSERVICE=envarin_exercise "${control[@]}" prove "${common[@]}" "${local_device[@]}" "${trial[@]}"
# Incoming writer
"${control[@]}" activate "${common[@]}" "${local_device[@]}" "${trial[@]}"
```

Staging re-encrypts the active full and all its increments with fresh content keys. The incoming writer processes recovered rows in the native device process. The incoming quorum authorizes a rollback-only database import. The exercise host signs an encrypted catalog for the incoming writer. Activation verifies the candidate packages and receipt before switching the protected head. Save the new digest independently. Promote `successor` to `policy` on all hosts, remove the used proposal, update the writer vault and run `verify` and a due capture. The previous config will fail closed. Provision the next successor before the next deadline.

Finish within the original 24-hour rotation window. For an expired or consumed failed trial, run `rotate --latest "$LATEST" --request "$ROTATION"` to start again with new approvals. A due capture poll also replaces expired non-emergency requests. A failed stage can leave inactive encrypted artifacts. Investigate these under the retention policy. Earlier epochs retain their original protection. The active manager cannot expire a different policy's archives. Keep independent historical policies, custody and retention controls. Rotation does not erase any copies.

### Respond to a suspected compromise

Report the affected active or pending device using the incident operator's protected register access.

```bash
"${control[@]}" compromise "${common[@]}" --latest "$LATEST" --pin "$AFFECTED_DEVICE_PIN"
```

This suspends managed captures, restoration, expiration and ordinary approvals, and cancels any in-flight migration. Report all affected devices. Isolate the hosts and remove their storage access separately. Preserve evidence and confirm the last trustworthy checkpoint before proceeding. Prepare a clean successor excluding all affected key material and run the rotation workflow. Only unaffected current custodians count. If fewer than the threshold survive, this workflow cannot recover the backup. There is no emergency quorum reduction.

The register is the enforcement point. Limit write access and monitor for rollback independently. A stolen key, old contributions and copies outside this manager cannot be recalled. Investigate exposed data and replace affected application credentials separately.

## Exercise the implementation

Run `python3 -m unittest discover -s recovery` and the [full disposable lab](README.md#run-the-drill). The [managed drill](../examples/lab/managed_drill.py) uses real independent vaults, a two-of-three policy, accelerated due times and isolated PostgreSQL targets. No customer data or permanent scheduled jobs are involved.

## Monitor backup key health

Run this read-only check on a customer monitor with access to the register, backup store, native device executable and protected public configuration. It needs no device vault, password or database connection. Supply the last independently recorded active checkpoint.

```bash
python3 recovery/managed.py health --device "$DEVICE" --config "$CONFIG" --latest "$LATEST"
```

The monitor verifies each package digest, link and writer signatures against the configured policy. It also checks a staged chain against the independently configured successor when present. It can run during a compromise hold. It never schedules a request or contributes a vote. The manager serializes reads with updates, so retry a busy register and alert on persistent failures.

Optionally add the following object to the top level of the manager config. The example uses 14 days of warning and a customer decision to deprecate AES recipient envelopes. The default window is seven days and the default list is empty. Allowed suite IDs are `aes256` and `chacha20`.

```json
{
  "health": {
    "warning_seconds": 1209600,
    "deprecated_suites": ["aes256"]
  }
}
```

| Exit | Status | Operator response |
|---|---|---|
| 0 | ok | Archive the observation with the independent checkpoint. |
| 1 | warning | Review upcoming rotation, deprecated suites, pending steps, spare custody and overdue jobs. |
| 2 | critical | Investigate a mismatch, unverified chain, incident hold, quorum loss, incomplete exercise or overdue rotation. |
| 3 | unknown | Restore missing evidence, schedule or monitor access. Retry and check the monitor itself. |

Treat any missing or invalid JSON output as a monitor failure. All findings remain visible when a more severe status takes priority. The active epoch age measures time since initialization or activation. Per-device ages measure first observation in this register and survive writer rotations for retained contacts. Registers created before observation tracking report unknown ages until the next capture or activation. Actual key generation dates are unavailable.

`eligible` counts distinct roster members remaining after incident exclusions. It cannot prove who is online or able to unlock their vault. `exercise-recorded` means the protected register contains a matching trial outcome. Only activation verifies the encrypted receipt with the incoming writer. Coverage describes the active and proposed chains. It excludes historical copies, storage replicas and configuration owner envelopes. For environment-level migration and service contacts use the matching client checkout's `crypto-health` command.

Keep reports private. Device fingerprints and custody metadata are operationally sensitive. Supply an independent checkpoint from outside the backup store and register. Omitting `--latest` leaves rollback confirmation unknown.

## Publish incident observations

The matching client checkout's `protocol/incidents-v1.md` describes the customer Agent, its local policy, notification routes, incident commands and independent checkpoints. Configure a separate stream per deployment. Run this command periodically from the trusted monitoring host.

```sh
python3 recovery/managed.py health --device "$DEVICE" --config "$CONFIG" \
  --latest "$LATEST" --feed "$PRIVATE_FEED"
```

The feed contains the deployment UUID, timestamp, status and fixed finding codes. The full report remains on standard output and should stay private. Use a dedicated path in a private directory. Only the trusted producer should have write access. The file is atomically replaced and rejects older timestamps and different deployment IDs. The backup feed is unsigned. The customer Agent signs its observations in a separate incident journal. A failed producer can leave the prior observation in place until the freshness deadline. Monitor the producer exit status independently.

Run `python3 examples/lab/incident_drill.py ../envarin` after building both native client executables for the standalone synthetic exercise. It uses disposable vaults and local inboxes.
