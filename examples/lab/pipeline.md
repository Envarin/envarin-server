# Submit a schema from CI

Run the [automated scenario](pipeline.dart) from the server checkout with a matching client, Docker, Java 21, Dart and Rust. Use synthetic data only.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

The test uses the real CLI with a dedicated machine key and a Keycloak service account. It checks first submission, approval, blocked inputs, incompatible changes, matching readiness, a pinned revision, tampering, replay, rotation, stale credentials and revocation. It inspects PostgreSQL and CLI output for synthetic plaintext markers.

For automatic renewal after each published revision and an independent preview, see the [customer-operated Agent](agent.md).

## Manual walkthrough

Start the [administration workspace](administration.md) and select the owner's device. Create a fresh set using `set-new PROJECT` and save its ID as SET. Use the UUID of an environment owned by this device as ENV. The lab prints the location of a temporary file containing the lab-schema client secret. Keep this terminal private.

In the client checkout, build the CLI and initialize a separate vault. Choose fresh test passwords of at least 16 bytes.

```sh
cargo build --locked --release --bin envarin-device
(cd apps/cli && dart pub get --enforce-lockfile)
dart compile exe apps/cli/bin/envarin.dart -o target/release/envarin-cli
mkdir -p .poc
./scripts/identity.sh init member .poc/ci
./scripts/identity.sh add member .poc/ci runner
./scripts/workload.sh key .poc/ci runner .poc/ci.public
```

Verify the printed machine pin independently. In the owner CLI grant this machine access to the repository contract and one readiness bit for the selected environment.

```text
ci-authorize SET 1 ENV lab-schema 00000000-0000-4000-8000-000000000006 MACHINE_PIN .poc/ci.public
```

Give the returned owner pin to the pipeline. Create a synthetic `.poc/contract.yaml` in the client checkout.

```yaml
schemaVersion: 1
application: example-api
variables:
  WORKER_TOKEN: {type: string, required: true, secret: true, minLength: 10}
```

Run the following command using the workspace issuer, API origin, IDs and owner pin. Supply the device password and lab-schema client secret at the hidden prompts. For automated use, supply the same two lines on private stdin. Replace the lab contract with the generated file from the exact application build in a real pipeline.

```sh
./scripts/ci.sh submit .poc/ci runner ISSUER API lab-schema SET ENV OWNER_PIN "$(git rev-parse HEAD)" .poc/contract.yaml
```

1. The first run returns `pending` and exits 2. Record the submission ID and receipt. In the owner CLI run `ci-review SET SUBMISSION RECEIPT`. The preview detects a required input.
2. Run `ci-apply SET 1 SUBMISSION RECEIPT`. With immediate publication the new revision is 2. If approvals are required, follow the [review workflow](changes.md) before continuing.
3. Refresh the grant with the same `ci-authorize` command at revision 2. Repeat the submission. The identical schema now reports `blocked` and exits 4.
4. Use `entry SET 2 secret ENV`, entering `WORKER_TOKEN` and a synthetic string at least ten characters long. Refresh the grant at revision 3. Repeat the submission with `--revision 3`. Expect `ready` and exit 0.
5. Increase the minimum length in the file to 11 and repeat the submission. Expect `incompatible` and exit 3 even if the existing value is long enough. The published configuration remains unchanged.
6. Run `ci-grants SET` and `ci-submissions SET` to see metadata. Revoke the current grant with `ci-revoke SET GRANT`. A further submission exits 1.

## Access boundaries

[Migration V7](../../migrations/V7__schema_pipelines.sql) stores encrypted grants and submissions. The runtime role needs SELECT and INSERT on both tables and UPDATE on the grant revocation timestamp. The [pipeline resource](../../core/src/main/java/io/envarin/server/SchemaPipelineResource.java) requires an active holder for grant administration. Only the bound issuer, client ID and subject with the API audience and `envarin.schema` scope can fetch the sealed baseline and submit a candidate. The server verifies both signatures, rechecks the current revision, authorization lifetime and live owner relationship, and records receipt metadata.

The pipeline cannot access the owner configuration or publish changes using these permissions. Its own gate is local. For review, the owner verifies the receipt and recomputes compatibility and readiness before applying the contract through the ordinary configuration API. Submission is separate from [workload release](deployment.md). The server never executes deployment commands.
