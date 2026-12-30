# Secret rotation lab

Use matching client and server checkouts. Run the following in the server root with the usual disposable Keycloak and PostgreSQL lab prerequisites.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

The [scenario](rotation.dart) initializes an isolated external API-key authority, creates two linked configuration sets and applies an approval requirement to the consumer. It tests a missing deployment, overdue credential, retry during approval, stale journal write, mismatched consumer, signed workload checks, interrupted retirement and restart. The [lab adapter](rotation_adapter.py) accepts release coordinates into a private inbox and deliberately drops one acknowledgment and one verification read. The workload fixture runs the real CLI checker with synthetic environment inputs. No production credentials or deployment destinations are used.

Read `protocol/secret-rotation.md` in the client checkout for scheduling, the external adapter interface and manual recovery boundaries. Rotation runs on the owner host. Quarkus cannot contact the provider or decrypt the credential.

## Flutter rotation of stored values

The connected lab (`python3 examples/lab/flutter_check.py ../envarin`) pairs Flutter with a disposable local adapter host. The owner changes an encrypted credential which a second service references. An independent reviewer approves the linked update. Two separate release checks exercise missing, mismatched and matching reports. A new mismatch after the retirement preview blocks the final action. The lab then simulates a dropped retirement response, restarts the adapter host and verifies the previous generation revoked and the replacement active.

This flow uses the existing owner rotation, change, deployment and report APIs with V21. It needs no additional database permissions. The provider process and the pairing code remain on the owner computer. See `protocol/secret-rotation.md` in the client checkout for setup and trust boundaries.

## Connected rotation controls

Apply [the V21 migration and API grants](../../README.md#customer-operated-agent). With matching builds, run `python3 examples/lab/flutter_check.py ../envarin` to test a separate provider-managed credential. The disposable authority drops a retirement acknowledgement. The owner inspects the failure, recovers the cycle, schedules and cancels an early start, requests emergency rotation, checks consistency and revokes the assignment. The scenario also checks stale, duplicate and unauthorized submissions.

For a current rotation job, the Agent posts a signed encrypted summary to `/v1/agents/sets/{set}/{job}/rotation/report`. The owner reads it through environment health and can post a signed packet to the sibling `rotation/request` endpoint. The Agent fetches a pending packet with its authenticated rotation journal read. Set `ENVARIN_ROTATION_CONTROL=1` on the Agent to accept requests. The server verifies scope, signatures, freshness and the current journal receipt. It cannot decrypt the operation or execute adapters. A successful POST acknowledges queueing only. Wait for the matching signed Agent outcome.

## Deployment

Apply [V13](../../migrations/V13__secret_rotation.sql) after V12. Upgrade the Rust device, Agent and witness verifier before emitting the first rotation event. The existing runtime role needs two additional permissions.

```sql
GRANT SELECT ON secret_rotation TO delivery_api;
GRANT EXECUTE ON FUNCTION rotation_append(jsonb,text) TO delivery_api;
```

Keep table writes restricted to the migration owner and the append function. Quarkus verifies both signatures, relationship, device, project, sequence, prior receipt and allowed transition. Access the latest encrypted checkpoint with GET on `/v1/rotations/{set}/{environment}/{binding}`. POST accepts an owner-signed packet and its gate. The database serializes checkpoint appends on the project audit cursor. A stale write returns HTTP 409.

The preparing and retiring requests commit to the complete current graph and their routing checks. The provider is external to this transaction. A successful retirement checkpoint means the owner has permission to attempt retirement. Only the subsequent verified checkpoint records successful provider verification. The server verifies the signed owner assertion and cannot independently verify the external authority.

These records are permanent controls in the witnessed project stream. Start a new [V18 backup chain](../../recovery/README.md). Back up the provider, deployment inventory, policy and workload keys separately. Before resuming a restored coordinator, reconcile both credential versions at the external authority.

## Customer-operated rotation Agent

The [Agent scenario](agent_rotation.dart) delegates one provider-backed entry through an approved configuration change. It rejects a modified policy and a corrupt local receipt, recovers from a lost retirement response across processes, checks two simulated instances, exercises a second emergency cycle and tests replay and withdrawal. The [fixture](managed_adapter.py) backdates a disposable credential and drops one reply. Run only with synthetic data.

The matching client guide is `protocol/agent-rotation.md`. This mode authorizes the Agent to coordinate provider-managed versions. It cannot alter owner revisions, post a validator result or issue CI grants. Enrollment issues a signed encrypted mandate with no environment projection.

GET and POST on `/v1/agents/sets/{set}/{id}/rotation` use the live Agent service identity and the assignment UUID as the V13 journal slot. The Agent signs each packet under the separate `agent-rotation` purpose. The final context field identifies the exact current job receipt. The server checks signer, scope, transition and predecessor before appending to the witnessed stream. No new database permissions are needed. The server sees phase, opaque cycle and routing metadata. The provider and rollout adapters are trusted customer components. Server acceptance of a checkpoint does not independently establish workload health.

## Recovery and CI verification

The Agent lab also reconciles an interrupted retirement, checks the committed provider state before resuming the same cycle and rejects recovery of an idle assignment. It runs the GitHub Action verifier against a fresh signed Agent report with synthetic workflow coordinates. Changing the run attempt or editing the signed body fails the check. The lab never dispatches a workflow on GitHub.

Use `integrations/rotation/README.md` and `integrations/github-actions/README.md` in the matching client checkout for provider tests and workflow examples. The PostgreSQL adapter schema belongs in a dedicated customer-controlled database. It is separate from the Envarin server migrations.
