# Check an application before deployment

Run the [automated scenario](schemas.dart) with a matching client and a disposable Keycloak and PostgreSQL lab. Use synthetic data only.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

The test drives the connected CLI through a real owner session. It checks an unauthorized import, conflicting constraints, missing credentials, a blocked export, a shared input change, a validated workload release, a tampered decision, stale publication and rollback. The lab checks database rows for synthetic plaintext markers.

## Check the connected Flutter workspace

Run `python3 examples/lab/flutter_workspace.py --client ../envarin --macos` from the server checkout. On the owner device create a test project, a Production environment and one set. Add `POOL_SIZE` with the base value `51`. Use the three files below in the **Schemas** page, one per layer. Preview and submit each in turn.

The Production check should flag the environment maximum and the missing repository secret. In **Configuration**, add a synthetic Production secret of at least eight characters for `SERVICE_TOKEN` and change the Production pool size to `50`. Recheck readiness. Enable strict validation under **Environment**, publish and verify that a change back to `51` is refused. Select the earlier blocked revision to compare its historical result.

The [connected test](flutter_check.py) covers cross-environment checks, conflicting policies, stale submissions, strict enforcement, approval and removal. This uses the existing encrypted batch endpoint and V20 database.

## Try it manually with the CLI

Follow [administration setup](administration.md) through recipient provisioning. Keep the owner session on the same device. Use a fresh project with immediate publication. Replace PROJECT, SET, ENV and ENTRY with their UUIDs or entry ID. Save these three files in the CLI working directory.

```yaml
# app.yaml
schemaVersion: 1
application: example-api
variables:
  POOL_SIZE: {type: integer, minimum: 1, maximum: 200, required: true}
  SERVICE_TOKEN: {type: string, secret: true, required: true, minLength: 8}
```

```yaml
# project.yaml
schemaVersion: 1
application: example-api
variables:
  POOL_SIZE: {minimum: 5, maximum: 100}
```

```yaml
# production.yaml
schemaVersion: 1
application: example-api
variables:
  POOL_SIZE: {minimum: 10, maximum: 50}
```

| Owner command | Expected outcome |
|---|---|
| `set-new PROJECT` | Enter a synthetic title. Save the returned SET. |
| `entry SET 1 config base` | Enter `POOL_SIZE` and `51` in the prompts. |
| `schema-check SET ENV app.yaml` | Missing required input. Revision 2 remains unchanged. |
| `schema-import SET 2 repository app.yaml` | The encrypted application contract is installed at revision 3. |
| `schema-import SET 3 project project.yaml` | Project limits apply to this set across environments. |
| `schema-import SET 4 ENV production.yaml` | Production narrows the allowed range. |
| `readiness SET ENV` | Expect `maximum` from the environment and `required` from the repository. Export and release publication are blocked. |
| `entry SET 5 secret ENV` | Enter `SERVICE_TOKEN` and a synthetic string at least eight characters long. |
| `view SET ENV` | Copy the pool entry ID as ENTRY. |
| `override SET 6 ENTRY ENV` | Enter `50`. |
| `readiness SET ENV` | Expect `validated` at revision 7. |
| `readiness SET ENV 5` | The old snapshot remains blocked. |

Add top-level `strict: true` to production.yaml and run `schema-import SET 7 ENV production.yaml`. Retry `override SET 8 ENTRY ENV` with `51`. The client rejects this save, even if the invalid value comes from a live shared set. The current head remains 8.

## What the server verifies

For [workload publication](deployment.md), the owner signs the readiness decision and encrypted revision digest in the release context. The [release API](../../core/src/main/java/io/envarin/server/ReleaseResource.java) checks the signatures, current revision and digest while holding the set lock. It accepts `validated` or `unconfigured`. The server trusts the submitting holder to perform the checks. It receives no contract, individual results, names or values.

Use `reports SET RELEASE RECEIPT` to verify the signed decision on the owner device. A valid decision can coexist with unavailable runtime evidence. A subsequent edit requires fresh publication for retrieval and leaves the previous decision attached to the original revision.
