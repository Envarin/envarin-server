# Environment access reviews

Apply [V12](../../migrations/V12__access_reviews.sql) after V11 and use matching client, Agent and recovery builds. Follow `protocol/access-reviews.md` in the client checkout for the owner's CLI workflow. Use synthetic data. The current [recovery tools](../../recovery/README.md) also require V18. Start a new backup chain after migration and retain matching builds for older archives.

## Run and observe

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

The lab sets the poll period to one second for automated tests. The default is 60 seconds. Configure a positive value with `ENVARIN_REVIEWS_POLL_SECONDS`. The timer runs in the Quarkus process and processes only configured schedules. PostgreSQL determines the deadlines. Keep database and client clocks synchronized. Concurrent workers take a transaction lock per environment, recheck status and suppress duplicate notices. If a poll fails the service logs an error and retries. Access checks apply the enforced deadline independently of polling.

The runtime role requires the existing application grants and the following additional permissions. Keep the migration owner separate. The application verifies signatures before calling the database decision function. Treat the runtime database credential as trusted.

```sql
GRANT SELECT ON review_state, review_queue, access_review TO delivery_api;
GRANT EXECUTE ON FUNCTION review_decide(uuid,jsonb),review_sweep(uuid) TO delivery_api;
```

The selected relationship must own the project and use the registered environment owner device. All routes below are relative to `/v1/access-reviews/{environment}`.

| Method and suffix | Result |
| --- | --- |
| GET | Policy rows and review targets with exact snapshot strings and SHA-256 stamps |
| POST | Verify the signed schedule, confirmation, suspension or reinstatement |
| POST /sweep | Process outstanding work in this environment and return the new event count |
| GET /history/{after} | Return up to 50 decisions and worker events after a project ordinal, starting at zero |
| GET /recent/{before} | Return up to 50 compact summaries in descending project ordinal order. Zero starts at the newest event. Pass the last ordinal to load older events. |

The connected Flutter dashboard uses the compact endpoint. It includes the owner device or scheduler origin, reason reference, schedule, and counts of bindings, grants and distinct key envelopes. Counts describe the snapshot at decision time. A suspension or automatic retirement applies to that snapshot. The full history endpoint retains the original records and signatures.

Run `python3 -B examples/lab/flutter_check.py ../envarin` after building the server to exercise the connected path in a disposable realm. The check covers non-owner denial, service recertification, mandatory escalation, stale decisions, supplier suspension alongside a separate direct relationship, reinstatement, enforced retirement and history pagination.

The snapshot includes the policy and last decision IDs, due time in epoch microseconds and routing metadata. The user and service keys are scoped to the environment by the database lookup. Service identities persist across rotations. A suspended organization blocks its invitations without disabling the organization globally. A supplier's separate direct grants require their own review. The Agent's encrypted job history, validation reports, delegated pipelines and publication gate check retirement. After reinstatement the old binding stays retired.

## Operational boundaries

- This version covers project invitations, shared configuration views, reviewer mandates, releases, schema pipelines and Agent jobs. The project owner, project-wide witnesses, organization membership and standalone delivery-slot fixture have separate lifecycles.
- Review events are permanent control evidence. They advance the project cursor and are excluded from administration-event compaction. The recovery tools verify the original JSONB commitments and terminal effects before restoration. Protect archives, receipts and the database separately.
- A signed policy authorizes automatic action. The service and database remain trusted to apply it and to supply complete routing information. Terminating existing host processes, rotating upstream credentials and deleting copies held by recipients require separate operational action.
- The worker writes reminders and escalations to the owner's queue and history. It sends no external messages. The queue derives bindings from historical rows. Measure query costs before using a large history.
