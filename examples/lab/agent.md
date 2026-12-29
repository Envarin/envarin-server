# Validate configurations on a customer machine

Run this synthetic scenario with matching server and client checkouts, Java 21, Docker Compose, Dart, Rust and Python 3.12. The lab builds a separate Agent executable and starts a temporary Keycloak realm and PostgreSQL instance.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

The [Agent test](agent.dart) extends the [CI workflow](pipeline.md). It checks approval before enrollment, wrong pins and scopes, release denial before the first result, automatic renewal, repeated polling, independent build previews, invalid secrets, repair, removal and validation without CI permissions. The harness checks storage and process output for synthetic plaintext markers.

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

For validation alone omit the last four arguments and use `validate` below. Finish any required approvals. Get BINDING and OWNER_PIN from `agents SET` and independently confirm the owner pin. On the Agent host run the following command with the lab issuer and API origin. Enter the Agent device password and lab-agent client secret when prompted.

```sh
./scripts/agent.sh watch .poc/agent runner ISSUER API lab-agent SET ENV BINDING OWNER_PIN refresh
```

1. Check `agent-status SET ENV` and `ci-grants SET` on the owner device. Run the existing CI submission again with the latest revision. No manual authorization is needed for the delegated runner.
2. Submit a contract that would require a longer token. After the next poll compare `preview` and `independent` using `ci-review SET SUBMISSION RECEIPT`. The current release remains unchanged.
3. Publish an invalid input under a non-strict policy. The next poll should report `blocked`, and the matching build should exit 4. Correct the input, wait for the next poll and retry.
4. Publish `agent-remove SET REV BINDING` at the current revision. The Agent loses access and the old CI grant stops working. Stop the polling process with Ctrl+C.

## Service boundary

[Migration V8](../../migrations/V8__customer_agents.sql) adds encrypted jobs, delegated CI authority and encrypted build previews. The runtime role needs SELECT and INSERT on agent_job, UPDATE on its result and checked_at columns, and UPDATE on schema_submission.preview in addition to the existing grants. The [lab bootstrap](run.py) applies those rights.

[AgentResource](../../core/src/main/java/io/envarin/server/AgentResource.java) requires the API audience, `envarin.agent` scope and the assigned issuer, client and service subject. GET and POST at `/v1/agents/sets/{set}/{binding}` fetch work and deliver signed reports with optional grants. POST at the same path plus `/preview` returns a candidate assessment encrypted to the owner. The active holder reads reports at `/v1/agents/sets/{set}/environments/{env}`. The server verifies scope, signatures and freshness. Only the owner client can inspect the signed report content and evaluate all release gates.

A 30-day delegation allows renewals after six days. Each report or CI grant lasts up to seven days within the delegation. A revision change invalidates prior work immediately. Watch mode authenticates afresh on each outbound poll. The lab trusts the service for current state, approval and revocation enforcement. See `protocol/agent-v1.md` in the matching client checkout for wire details and limitations.
