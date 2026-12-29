# Secret rotation lab

Use matching client and server checkouts. Run the following in the server root with the usual disposable Keycloak and PostgreSQL lab prerequisites.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

The [scenario](rotation.dart) initializes an isolated external API-key authority, creates two linked configuration sets and applies an approval requirement to the consumer. It tests a missing deployment, overdue credential, retry during approval, stale journal write, mismatched consumer, signed workload checks, interrupted retirement and restart. The [lab adapter](rotation_adapter.py) accepts release coordinates into a private inbox and deliberately drops one acknowledgment and one verification read. The workload fixture runs the real CLI checker with synthetic environment inputs. No production credentials or deployment destinations are used.

Read `protocol/secret-rotation.md` in the client checkout for scheduling, the external adapter interface and manual recovery boundaries. Rotation runs on the owner host. Quarkus cannot contact the provider or decrypt the credential.

## Deployment

Apply [V13](../../migrations/V13__secret_rotation.sql) after V12. Upgrade the Rust device, Agent and witness verifier before emitting the first rotation event. The existing runtime role needs two additional permissions.

```sql
GRANT SELECT ON secret_rotation TO delivery_api;
GRANT EXECUTE ON FUNCTION rotation_append(jsonb,text) TO delivery_api;
```

Keep table writes restricted to the migration owner and the append function. Quarkus verifies both signatures, relationship, device, project, sequence, prior receipt and allowed transition. Access the latest encrypted checkpoint with GET on `/v1/rotations/{set}/{environment}/{binding}`. POST accepts an owner-signed packet and its gate. The database serializes checkpoint appends on the project audit cursor. A stale write returns HTTP 409.

The preparing and retiring requests commit to the complete current graph and their routing checks. The provider is external to this transaction. A successful retirement checkpoint means the owner has permission to attempt retirement. Only the subsequent verified checkpoint records successful provider verification. The server verifies the signed owner assertion and cannot independently verify the external authority.

These records are permanent controls in the witnessed project stream. Start a new [V13 backup chain](../../recovery/README.md). Back up the provider, deployment inventory, policy and workload keys separately. Before resuming a restored coordinator, reconcile both credential versions at the external authority.
