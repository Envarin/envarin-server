# Keycloak workload federation

Envarin continues to authorize the Keycloak issuer, service account subject UUID, client ID, scope and current grant. An external JWT authenticates the client at Keycloak's token endpoint through [federated client authentication](https://www.keycloak.org/2026/01/federated-client-authentication). Quarkus only accepts the resulting Keycloak access token. Neither the external JWT nor the database credential becomes an Envarin grant.

## Prepare an offline realm

This proof of concept targets Keycloak 26.8.1 with the `client-auth-federated` feature enabled. It uses a dedicated OpenID Connect identity provider for each external issuer. Review the [server administration guide](https://www.keycloak.org/docs/26.8.0/server_admin/) before applying a configuration. Use a disposable realm first. The tool writes a new file, never updates a running realm and refuses to overwrite an existing output.

1. In the Flutter owner workspace, open **Workload identities**, add the Kubernetes and GitHub mappings and export the combined plan into a private directory. You can also start from [example.json](example.json). Keep the realm export separate from this plan and never open the realm in Flutter. Set `audience` to the canonical HTTPS URL of the receiving Keycloak realm. Match the CI runner profile and the Kubernetes projection exactly.
2. Use trusted Kubernetes issuer and JWKS URLs accessible from Keycloak. Use the exact service account namespace and name. The identity provider permits reuse within a 600-second lifetime to support projected tokens across Agent polls. A copied bearer token can be replayed within this window. This OIDC path verifies signatures offline and does not check pod deletion through TokenReview. Vault uses its own [Kubernetes login](https://developer.hashicorp.com/vault/api-docs/auth/kubernetes) and independent audience.
3. For GitHub.com use the exact subject from the approved workload's [OIDC configuration](https://docs.github.com/en/actions/reference/security/oidc). Repository subjects can include immutable IDs, an environment or a branch. Restrict changes to the trusted workflow and enforce protected environment and branch rules. Other jobs with the same subject can authenticate as that client. The helper uses the [GitHub issuer's published JWKS URL](https://token.actions.githubusercontent.com/.well-known/openid-configuration) and disables assertion reuse.
4. Map only dedicated service clients with the intended scopes. Do not mix the GitHub schema role with a deployment or rotation role. The helper preserves the client and service user identities, replaces their client-secret authentication with `federated-jwt` and sets a 120-second access token lifetime. It rejects duplicate mappings, wildcard subjects and interactive clients. Review other existing realm settings before import.

```sh
python3 federation/clients.py /private/realm.json /private/plan.json /private/prepared-realm.json
python3 -m unittest discover -s federation
```

The generated import can contain sensitive data from the original realm. Keep both files out of source control. Import into a new test realm or use your existing change procedure for live realms. Verify issuer, service account ID, audience, scopes and current grants after any import. Existing sessions can remain usable until expiry. Rotate removed secrets if rolling back. Use a trusted Keycloak connection and never route based on unverified JWT content.

## Run the labs

Use the matching client checkout. Prepare the [standard lab](../examples/lab/README.md), Python 3.12 with the client's `integrations/rotation/requirements.txt`, OpenSSL, and envtest binaries for the current machine. The integrated scenario also needs local Vault, initdb and pg_ctl binaries. Use full paths. Run the tests without a live cluster or cloud credentials.

```sh
export KUBEBUILDER_ASSETS=/absolute/path/to/envtest
export ENVARIN_VAULT_BINARY=/absolute/path/to/vault
python3 examples/lab/federation_test.py --client ../envarin
./mvnw verify
python3 examples/lab/run.py --client ../envarin --workload-identity
python3 examples/lab/flutter_check.py ../envarin --workload-identity
```

The [federation test](../examples/lab/federation_test.py) provisions a loopback Kubernetes API and disposable Keycloak realm. It exercises real service account TokenRequests, a local signing fixture for the GitHub issuer, and the Dart login path. It checks audience, wrong subject, wrong signature, expiry, client mismatch and replay. It uses pinned fixture verification keys. It does not contact GitHub Actions or test live JWKS rotation.

The [leased deployment](../examples/lab/leased_deployment.dart) adds a dedicated deployment identity in a temporary realm. It publishes the lease profile digest in an encrypted release and tests runtime login, renewal, synchronous cleanup and a signed encrypted exit report. See `protocol/workload-identity.md` and `integrations/github-actions/README.md` in the client checkout for workload and workflow setup.

## Protected device lab

With the matching client checkout, install SoftHSM and the client's `integrations/protection/requirements-test.txt` into the lab Python environment. Set the standard Vault and envtest paths above. Use absolute paths to the installed SoftHSM library and utility.

```sh
export SOFTHSM_MODULE=/usr/lib/softhsm/libsofthsm2.so
export SOFTHSM_UTIL=/usr/bin/softhsm2-util
python3 examples/lab/run.py --client ../envarin --workload-identity
python3 examples/lab/flutter_check.py ../envarin --workload-identity --protected-device
```

This opt-in path creates a temporary token with a simulator PIN and a dedicated AES key. It calls the public provisioning command twice, verifies fingerprint stability and uses the public contact to publish an owner-signed release. The deployment receives a projected Kubernetes token and a protected profile with empty stdin. It requests a database lease, runs the test program and submits an encrypted report. The lab checks the result and PostgreSQL role removal. All provider access stays on the client host. This mode tests device unlock. Add the separate TPM option below to exercise measurement enforcement.

See the matching client's `integrations/protection/README.md` for trust boundaries, replacement procedures and TPM, PKCS#11 and AWS KMS profiles.

## Attested deployments

Upgrade the client, witness, recovery tools and server together. Apply migrations in order through [V22](../migrations/V22__verification_monitor.sql) before granting the permissions below. Apply [V14](../migrations/V14__workload_trust.sql), [V15](../migrations/V15__continuous_trust.sql), [V16](../migrations/V16__measurement_updates.sql), [V17](../migrations/V17__fleet_trust.sql) and [V18](../migrations/V18__wave_governance.sql), then start a [new backup chain](../recovery/README.md). Extend the existing application role as in the disposable lab.

```sql
GRANT SELECT ON fleet_event, fleet_current, fleet_members TO delivery_api;
GRANT EXECUTE ON FUNCTION fleet_tick(uuid), fleet_step(uuid,uuid,jsonb), fleet_record(uuid,uuid,uuid,text,int,text,jsonb) TO delivery_api;
GRANT SELECT ON workload_trust, trust_current TO delivery_api;
GRANT SELECT, INSERT, UPDATE(observed_at) ON trust_seen TO delivery_api;
GRANT SELECT, INSERT, UPDATE(events,health) ON trust_monitor TO delivery_api;
GRANT EXECUTE ON FUNCTION trust_sweep() TO delivery_api;
GRANT EXECUTE ON FUNCTION trust_append(jsonb,text) TO delivery_api;
GRANT SELECT, INSERT, UPDATE(ticket_hash), DELETE ON quote_challenge TO delivery_api;
```

The first owner-signed target policy enables an environment-wide allowlist. Plan this transition before publication. Read the matching client's `protocol/workload-trust.md` for the policy file, AK verification prerequisites and CLI operations. The owner lists or enrolls targets through GET or POST on `/v1/releases/sets/{set}/trust/{env}`. Each new state points to its predecessor. The database serializes changes with release access and rejects previously used pins and AKs in that environment. The trust history is part of the project witness stream.

For enabled environments, the workload requests a challenge at `POST /v1/releases/{release}/attest/{operation}` and supplies evidence at `POST /v1/releases/{release}/attest`. Operations are `fetch`, `challenge` and `report`. The client supplies its one-use ticket in `X-Envarin-Ticket` on the corresponding release request. The server stores hashes of tickets and login tokens. Avoid logging authorization headers, evidence and ticket responses. The challenge limit is 128 pending entries per release. The runtime verifies both Envarin signatures and a fresh quote under the pinned RSA AK. Authenticated measurement drift produces an immediate persistent suspension. The server retains signed drift evidence. A failed operation cannot reactivate a suspended identity.

### Continuous service trust

V15 invalidates any in-flight attestation challenges on upgrade. Existing deployment policies remain effective. Each purpose has its own allowlist. The first Agent or CI enrollment restricts that service class in the environment. The first witness enrollment restricts all readers of that project. Provision every service identity before depending on protected jobs. Customer verifier keys are pinned by the owner in signed policy. See the matching client checkout's `integrations/protection/VERIFICATION.md` for registration and relay setup. The API has no access to the private verifier key or the raw boot log.

For a service, POST the exact method and path in an `operation` field to `{base}/attest/start`, then POST device and TPM proofs plus any required verifier signature to `{base}/attest`. The client sends the resulting ticket once in `X-Envarin-Ticket`. The bases are `/v1/agents/sets/{set}/{job}`, `/v1/ci/sets/{set}/environments/{env}` and `/v1/audit/{project}`. All requests must retain a live grant and the same access token. The API derives the service receipt from the purpose, scope and current grant or reader binding.

Use `trust-list SET ENV` for purpose, deadline and suspension reason. Only successful proofs advance a nonzero silence window. The database checks deadlines inline, including when reusing an Agent result or a delegated CI grant. The application polls for overdue policies every five seconds in batches of up to 128 and appends suspensions to the project history. A late check-in cannot automatically reinstate the device. Monitor scheduler errors and database clock health. Denial depends on coordinator and database integrity. A signed verifier response does not force a malicious operator to enforce policy.

### Signed OS baseline transitions

Use the matching client checkout's `integrations/protection/ROLLOUT.md` to configure the customer-operated mTLS listener and local relay. A pinned verifier is required for an in-place OS update. Existing single-digest policies remain valid. Supply a manufacturer CRL bundle for all independent verifier commands.

V16 allows an active device to keep its existing keys while staging a successor. The owner signs the entire unchanged policy with a new ID, the latest predecessor, a fresh candidate digest and a bounded start and retirement time. Each approved transition and first verified boot is committed to the witnessed stream. Staging copies the existing observation time. An expired window or overdue service denies access inline, even when the background sweep is delayed. Only the successful promotion request gets a ticket for the new state. Reusing an earlier measurement, carrying an old ticket across transitions or trying to reactivate a suspended identity through staging fails.

After a restore, check the verifier markers against the latest witnessed policy. Recovery keeps the transition evidence and omits transient tickets and last-seen timestamps. Maintain clock synchronization between verifier and API. Monitor certificate expiration, revocation data freshness and deadlines independently.

### Environment fleet management

Use the matching client checkout's `protocol/fleet.md` for the owner workflow. All paths below require a selected, active owner relationship and the device that owns the environment. The base is `/v1/fleet/sets/{set}/environments/{env}`. The set proves project ownership. Resources are shared across sets in that environment.

| Request | Purpose |
| --- | --- |
| GET base | Counts, device observations, catalog, rollout heads and active membership |
| GET `/prepare/{group}/{baseline}` | Signed catalog entries and enrollment evidence for local signing |
| POST base | Dual-signed creation or owner control with the expected rollout head |
| GET `/rollouts/{plan}/governance` | Owner proof, exact ordered stage fields without stage signatures, release count and current head of a pending governed plan |
| POST `/rollouts/{plan}/governance` | Submit a controller-signed, administrator-approved permit for the next exact range |
| GET `/rollouts/{plan}/stages/{target}` | Released stage for the named device while still pending |

The monitor polls every five seconds. Each tick locks its environment, checks owner and device liveness, verifies the observation gate and uses one transaction for a whole wave. Another scheduler skips a locked environment. Failures are isolated per rollout. A paused plan retains its reservation. An owner may resume after checking health or cancel future releases. Staged and promoted devices retain their existing trust deadlines and measurements.

A governed plan commits to an extra policy digest. The monitor can pause or complete it, but only the owner-authenticated permit endpoint can release a wave through the API. Quarkus verifies the controller signature, distinct roster approvals and every required signed observation under the environment lock. PostgreSQL rechecks the head, range, expiry and live device gates in the append transaction. A 403 can indicate a missing or invalid permit. A 409 can indicate a changed head, waiting gate or automatic pause. Read health before retrying. Completed, cancelled, paused and fully staged plans have no pending request.

Protect the database, runtime credentials and backups. The database holds pre-signed packets and relies on Quarkus for signature validation. An operator controlling the coordinator can bypass its checks or withhold data. Install the customer's independent policy and permit on each verifier as described in the client checkout's `protocol/governance.md`. Plans without a policy still use coordinator sequencing. V18 records the public policy and consumed permits, including their health evidence, in the witnessed project history. Raw last-seen data stays transient. Keep controller checkpoints and verifier state outside the service.

### Exercise

To run the isolated exercise, prepare the protected-device lab and build the client's `envarin-protection-test` image as described in `integrations/protection/README.md`. The example starts a temporary network-isolated software TPM. Its helper uses Docker only in this test. Never grant a workload Docker access for attestation.

```sh
python3 examples/lab/run.py --client ../envarin --workload-identity
python3 examples/lab/flutter_check.py ../envarin --workload-identity --protected-device --attested-device
```

The lab tries a wrong AK, verifies ticket isolation and replay prevention, obtains a leased credential, changes PCR 7 while a child application runs, and checks that reauthorization stops the child and records the suspension. It rejects a stale predecessor and retired keys before exercising a fresh owner-approved device and release. The CI fixture additionally activates an AK against a synthetic EK certificate, replays a measured boot log and requires an independent signature over mTLS. A three-device rollout requires two independent fixture approvals per wave. The lab rejects an insufficient quorum despite a valid controller signature, rejects replay and releases a CI canary. A second simulated boot promotes its dual-signed candidate and verifies that the owner cannot restage the retired digest on that enrollment. An unresponsive second device blocks release to the third. The separate [rollback-only SQL fixture](../examples/lab/fleet.sql) simulates observations to cover silent canaries, soak time and completion. The lab tests fresh Agent and witness proofs, silence suspension and denial of cached Agent results and delegated CI grants before the sweep. The verifier shares the isolated TPM container only in this test.


The optional Flutter check needs the [connected workspace prerequisites](../examples/lab/README.md) and a matching release build of `envarin-bridge`. It applies a plan generated by the Flutter workspace code to the disposable realm with local verification keys. It tests GitHub assertion replay rejection, independent approval of the encrypted lease binding, projected Kubernetes authentication, supervised database access across renewal, PostgreSQL role removal, signed evidence inspection and release withdrawal. It leaves the ordinary Flutter check independent of the Vault and Kubernetes lab dependencies.

### Protected Flutter device check

To exercise passwordless Envarin startup, install the client's `integrations/protection/requirements-test.txt` in the same Python environment. Set `SOFTHSM_MODULE` and `SOFTHSM_UTIL` to absolute, normalized paths for the SoftHSM module and utility. Keep the workload identity prerequisites above.

```sh
python3 examples/lab/flutter_check.py ../envarin --workload-identity --protected-device
```

The lab prepares a disposable SoftHSM token, creates an operator profile with the Flutter workspace code and runs its generated script twice. It checks that both the device pin and public contact survive restart. The approved workload uses the profile digest, projected tokens and empty stdin for Vault-backed execution. Only the fixture uses its local test PIN file. No real cloud or hardware account is required.

### Attested Flutter recovery check

The owner-only `GET /v1/releases/sets/{set}/trust/{env}/inventory` endpoint requires ownership of the set and environment. It returns the signed public baseline for each target, its latest state ID, audit ordinal and server timestamps in epoch seconds. A suspension or promotion can have a different ID from the last signed policy. No configuration values, raw quotes or tickets are returned. The existing CLI list and enrollment routes remain unchanged.

V22 retains up to 24 operational events and the most recent signed certificate report per proof policy. Inventory merges recent outcomes with policy transitions and returns up to 24 events per target. Event times use Unix seconds. A verifier denial and an unavailable verifier can both produce a missing verdict. Requests that never reach the proof handler are invisible. Only successful proofs advance the silence deadline. The monitor table is transient. Use the project audit stream for durable policy decisions.

Build the current protection simulator image using the client checkout's `integrations/protection/README.md`. Use the same disposable lab and SoftHSM prerequisites as above, plus the verifier dependencies from that checkout.

```sh
python3 examples/lab/flutter_check.py ../envarin --workload-identity --protected-device --attested-device
```

The check uses an isolated software TPM, a silent spare target and a live leased workload. It exercises automatic suspension, lease cleanup, refusal of stale decisions and reused keys, key replacement on the same target, reissue and a fresh successful proof. It starts a customer verifier with Flutter profiles and local test paths, checks the signed TLS, endorsement and CRL snapshot and verifies denial after installing a stale CRL. It does not depend on host TPM devices or a cloud account.
