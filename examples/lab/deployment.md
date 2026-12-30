# Deliver a revision and verify it privately

Use **synthetic data only**. The matching client and server checkouts have a fully automated test. Run it from the server directory with the [local prerequisites](../../README.md#run-locally).

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

The [deployment test](deployment.dart) uses a real Keycloak service account, PostgreSQL and a separate workload vault. It checks access boundaries, completed export records, isolated process injection, absent and changed inputs, modified reports, replay, replacement and withdrawal. The runner scans the stored rows for known plaintext markers.

For a manual run, follow [configuration setup](configuration.md) through revision 4 and keep the server workspace running. Use the actual IDs for SET, ENV and INVITE and the independently verified CODE. Use one-word file paths inside a private directory. The interactive CLI uses whitespace to separate arguments.

## Hand off a file

From the owner session, export the current environment and compare it locally.

```text
export SET 4 ENV docker .poc/deployment.env
verify-file SET 4 ENV docker .poc/deployment.env
exports SET
```

The comparison returns a match or mismatch against exact bytes. Existing paths are never replaced. Supported profiles are `shell`, `dotenv` (python-dotenv), `docker`, `pod` (kubectl), `ansible` (YAML-compatible JSON) and `json`. Use a private local filesystem with hard-link support. Treat all generated files as plaintext secrets.

For an authorized recipient, the owner can issue `share SET 4 INVITE CODE config.read,export,secret.read`. This replaces earlier rights and permits reading all effective secrets. The recipient can then run `export-grant SET 4 INVITE CODE json .poc/recipient.json` or `verify-grant SET 4 INVITE CODE json .poc/recipient.json`. The owner sees reported exports, including the format, revision, device and environment. A client can omit a report. A reported file says nothing about deployment.

## Provision a workload

This path works independently from a human recipient's export grant. In a separate terminal at the client root, build both native executables and create a fresh workload vault. Use test passwords of at least 16 bytes. Only the public file and its pin go to the owner.

```sh
cargo build --locked --release --bin envarin-device
(cd apps/cli && dart pub get --enforce-lockfile)
dart compile exe apps/cli/bin/envarin.dart -o target/release/envarin-cli
mkdir -p .poc
./scripts/identity.sh init member .poc/machine
./scripts/identity.sh add member .poc/machine runner
./scripts/workload.sh key .poc/machine runner .poc/runner.public
```

The workload uses the member key format without enrollment in a person's organization. Keep this vault separate from personal devices. Compare the printed PIN through an independent authenticated channel. Choose UUIDs for TARGET and INSTANCE, for example with `python3 -c 'import uuid; print(uuid.uuid4())'` twice. Reuse TARGET when replacing a deployment. Each replica should have a different INSTANCE.

In the owner CLI run the following command using the lab deployer's fixed subject UUID. The owner selects a single environment and target for this release. The service receives all effective values, including secrets.

```text
publish SET 4 ENV TARGET lab-deployer 00000000-0000-4000-8000-000000000002 PIN .poc/runner.public
releases SET
```

Save the RELEASE and RECEIPT printed by the owner CLI. Provide both to the workload over the trusted channel. The receipt pins the encrypted release to the owner's signature and the target. An edit invalidates all existing releases of that set. Publishing again for the same set, environment and target replaces its previous release. The lab enforces a 24-hour expiry.

## Publish from Flutter

Alternatively start the connected lab using `python3 examples/lab/flutter_workspace.py --client ../envarin --macos --workload` from the server checkout. The private terminal shows the issuer, API origin and path to a temporary owner-only file containing the disposable lab-deployer secret. The launcher removes the file at shutdown. Set up an owner project with an environment, set and synthetic input. Open **Deployments** and choose the environment. Enroll the operator's public file using the client, subject and independent pin above. Save the owner profile for reuse. Publish and preserve the release ID and receipt. Download the encrypted bundle separately.

From the client checkout, an authorized workload can use the exported file with the same service account and independent receipt.

```sh
./scripts/workload.sh check .poc/machine runner ISSUER API lab-deployer RELEASE RECEIPT INSTANCE --bundle RELEASE_FILE
```

Return to **Verify release** to inspect the signed observation. Replace or withdraw the release and try the same file again. The supported CLI should refuse it. The [connected test](flutter_check.py) drives separate owner and workload processes and checks a match, mismatch, modified file and superseded release.

## Retrieve, launch and observe

Replace ISSUER and API with the two URLs printed by the workspace. Its private temporary file holds the lab-deployer Keycloak secret. Use the device password followed by that secret at the hidden prompts. Automation can instead supply them on separate lines through private stdin. Keep them out of arguments, application environments and build logs.

```sh
./scripts/workload.sh fetch .poc/machine runner ISSUER API lab-deployer RELEASE RECEIPT INSTANCE
./scripts/workload.sh run .poc/machine runner ISSUER API lab-deployer RELEASE RECEIPT INSTANCE -- /usr/bin/true
./scripts/workload.sh check .poc/machine runner ISSUER API lab-deployer RELEASE RECEIPT INSTANCE
```

- **Fetch** verifies local decryption. It prints only `retrieved`.
- **Run** starts the absolute program with the resolved environment, closes stdin and discards its output. Use a short trusted deployment job. The sample exits successfully without examining its inputs.
- **Check** compares the current checker environment. A clean shell will normally produce `mismatch`. For a positive test, export revision 4 as `shell` to `.poc/test.sh` and source that trusted synthetic file inside a disposable subshell before invoking the checker there. Avoid shell tracing. The checker ignores unrelated variables and compares every managed key, distinguishing empty from missing. It measures raw inputs only.

Exit code 0 means success, 2 means mismatch or a failed job, and 1 means the operation or evidence submission was unavailable. The five-minute challenge must still be valid when the result reaches the API. A job may already have run if reporting fails.

## Inspect evidence

In the owner session use `reports SET RELEASE RECEIPT`. The owner vault authenticates the release and decrypts the latest 20 results. Look at mode, instance and observation time separately. An exit success can coexist with an environment mismatch. Missing evidence is unavailable. Observations older than five minutes and superseded releases are stale. A compromised checker or host can misrepresent its inputs. This lab has no independent fleet inventory or effective framework property checks.

Use `withdraw SET RELEASE` to stop further retrieval and reports. The owner can still inspect historical evidence. Stop the workspace to remove disposable services and its client secret file. The manually created vaults and plaintext exports remain on disk. Keep them private and dispose of the synthetic copies when finished.
