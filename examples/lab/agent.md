# Validate configurations on a customer machine

Run this synthetic scenario with matching server and client checkouts, Java 21, Docker Compose, Dart, Rust and Python 3.12. The lab builds a separate Agent executable and starts a temporary Keycloak realm and PostgreSQL instance.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

The [Agent test](agent.dart) extends the [CI workflow](pipeline.md). It checks approval before enrollment, wrong pins and scopes, release denial before the first result, automatic renewal, repeated polling, independent build previews, invalid secrets, repair, removal and validation without CI permissions. It also removes approvals and publication signatures, changes a threshold, replays a genuine older revision, corrupts a checkpoint, simulates a failed delivery and catches up across two offline changes. A second binding requires one approval locally and rejects a later switch to immediate publication. The harness checks storage and process output for synthetic plaintext markers.

## Connected Flutter workspace

Run `python3 examples/lab/flutter_check.py ../envarin` from the server checkout with the Flutter SDK available. The test drives the connected Dart workspace with a separate Agent process. It enrolls a redistribution Agent, delegates a share, publishes an update, verifies the signed check-in and delivery, removes the binding and confirms the old Agent cannot fetch more work. The full lab also checks idle polls, current revision scoping and owner-only health access.

For manual testing, use **Agents** in the owner's open project. Choose the set and environment and use **Enroll Agent** with the public contact generated below. After publication, **Setup details** supplies the public identifiers for operator initialization. Verify the owner pin and revision digest independently. Keep the vault and service credentials on the operator host.

## Try it manually

Start the [interactive workspace](administration.md) and follow the [CI setup](pipeline.md) through installation of a passing repository schema. Keep the environment ID, set ID, current revision, CI public file and independently verified CI pin. The workspace prints separate paths for the temporary lab-agent and lab-schema secrets.

From the client checkout with the CLI already built, create the **separate** Agent vault. Use only disposable test passwords.

```sh
(cd apps/agent && dart pub get --enforce-lockfile)
dart compile exe apps/agent/bin/envarin_agent.dart -o target/release/envarin-agent
./scripts/identity.sh init member .poc/agent
./scripts/identity.sh add member .poc/agent runner
./scripts/workload.sh key .poc/agent runner .poc/agent.public
```

Verify the new pin independently. In the owner CLI replace the placeholders and run the following command on one line. The Agent can decrypt the selected environment's effective values and rules, including secrets.

```text
agent-add SET REV ENV lab-agent 00000000-0000-4000-8000-000000000007 AGENT_PIN .poc/agent.public lab-schema 00000000-0000-4000-8000-000000000006 CI_PIN .poc/ci.public
```

For validation alone omit the last four arguments and use `validate` below. Finish any required approvals. After publication run `agents SET`. Confirm BINDING, OWNER_PIN, the new revision REV and its ANCHOR digest with the owner independently. Initialize once on the Agent host using only the device password. This lab uses `0 0` to follow the signed policy and allow immediate changes. Use `2 1 OWNER_ORG` for two approvals including one in a pinned owner organization, after configuring an appropriate policy and eligible reviewers.

```sh
./scripts/agent.sh init .poc/agent runner ISSUER API lab-agent SET ENV BINDING OWNER_PIN refresh REV ANCHOR 0 0
```

Start polling with the same arguments. Enter the Agent device password and lab-agent client secret when prompted.

```sh
./scripts/agent.sh watch .poc/agent runner ISSUER API lab-agent SET ENV BINDING OWNER_PIN refresh
```

1. Check `agent-status SET ENV` and `ci-grants SET` on the owner device. Run the existing CI submission again with the latest revision. No manual authorization is needed for the delegated runner.
2. Submit a contract that would require a longer token. After the next poll compare `preview` and `independent` using `ci-review SET SUBMISSION RECEIPT`. The current release remains unchanged.
3. Publish an invalid input under a non-strict policy. The next poll should report `blocked`, and the matching build should exit 4. Correct the input, wait for the next poll and retry.
4. Publish `agent-remove SET REV BINDING` at the current revision. The Agent loses access and the old CI grant stops working. Stop the polling process with Ctrl+C.

## Independent evidence

Follow the [witness walkthrough](audit.md) to establish a separate customer-controlled copy of the project history. To require that evidence for a new Agent, append `--witness ARCHIVE PIN MAX_AGE_SECONDS` to the Agent initialization command. Keep the signed archive accessible read-only, with no witness credentials on the validation host.

## Service boundary

[Migration V8](../../migrations/V8__customer_agents.sql) adds encrypted jobs, delegated CI authority and encrypted build previews. The runtime role needs SELECT and INSERT on agent_job, UPDATE on its result and checked_at columns, and UPDATE on schema_submission.preview in addition to the existing grants. The [lab bootstrap](run.py) applies those rights.

[Migration V9](../../migrations/V9__agent_governance.sql) stores the signed governance evidence on each job. Old jobs have no proof and are ineligible for work and new releases. Use matching binaries and a new published revision for existing installations. Re-enroll when moving to a fresh vault. A missing checkpoint is never initialized by polling.

[AgentResource](../../core/src/main/java/io/envarin/server/AgentResource.java) requires the API audience, `envarin.agent` scope and the assigned issuer, client and service subject. GET and POST at `/v1/agents/sets/{set}/{binding}` fetch work and deliver signed reports with optional grants. GET at the same path plus `/history/{revision}` retrieves an earlier job with its proof only while the matching binding is active. The native Agent checks each intermediate parent and authorization before processing the latest head. POST at the same path plus `/preview` returns a candidate assessment encrypted to the owner. The active holder reads reports at `/v1/agents/sets/{set}/environments/{env}`. The server verifies scope, signatures and freshness. Only the owner client can inspect the signed report content and evaluate all release gates.

A 30-day delegation allows renewals after six days. Each report or CI grant lasts up to seven days within the delegation. A revision change invalidates prior work immediately. Watch mode authenticates afresh on each outbound poll. The Agent verifies the signed policy, votes and publication decision locally. The service remains responsible for current membership, delivery of the latest head and revocations. See `protocol/agent-v1.md` in the matching client checkout for wire details and limitations.

## Unattended redistribution

Use a separate service account and Agent vault. The owner enrolls the public key for one set and environment and opts in on each share. This role can read **all effective entries including secrets** in its scope. The service never receives decryption keys. Use matching clients and the [V20 schema and API grants](../../README.md#customer-operated-agent).

1. In the owner CLI run `agent-redistribute SET REV ENV CLIENT SUBJECT AGENT_PIN PUBLIC_FILE`. Complete publication and obtain BINDING, OWNER_PIN, REV and ANCHOR from `agents SET`.
2. Initialize the Agent as above, replacing `refresh` with `redistribute` and using the dedicated client. Run `watch` with the same mode or use `once` to execute one pass.
3. On the owner device run `share SET REV INVITE CODE config.read,secret.read agent:BINDING`. This authorizes all current entries within the selected rights. The Flutter sharing dialog also supports selecting the enrolled Agent.
4. Publish a change. The previous grant becomes stale until delivery succeeds. Check `grants SET` for the replacement. Existing secret values follow by default. A new secret stays hidden until explicit sharing. Reauthorize after any environment sharing policy edit.
5. Use `unshare SET INVITE` to stop access or publish `agent-remove SET REV BINDING` to retire the whole assignment.

The Agent calls GET at `/v1/agents/sets/{set}/{binding}/redistribution` for stale grant IDs. GET at that path plus `/{parent}` gives the encrypted mandate and sealed progress. POST on the same route accepts an Agent-signed view, owner receipt and next progress packet. [GrantRedistribution](../../core/src/main/java/io/envarin/server/GrantRedistribution.java) rechecks live membership, device pins, assignment, policy version, head, signatures, recipient binding and exact predecessor. It replaces one grant and records the witnessed evidence atomically. No request can choose a new recipient or extend the original rights. This mode does not authorize CI or satisfy a validation gate.

The loopback lab exercises offline catch-up, repeated polling, withheld names, explicit release, policy replacement, withdrawal and binding removal. The default profile submits a delayed signed response again after policy replacement and withdrawal to check that both races fail closed.
