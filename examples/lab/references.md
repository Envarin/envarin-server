# Share configuration between services

The [automated scenario](references.dart) covers whole sets, aliased entries, nested dependencies, live updates, frozen history, permissions, exports and rejected partial saves. It runs with the other lab scenarios from the server directory.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

## Connected Flutter example

Run `python3 examples/lab/flutter_workspace.py --client ../envarin --macos` from the server checkout. Use the disposable owner account and one device throughout. Create a test project, a Production environment and three sets named Shared, API and Worker.

1. In Shared, add a test timeout variable and a synthetic secret to Production.
2. In **References**, select API and Production. Add Shared as a live whole-set reference with prefix `UP_`. Leave the secret unchecked. Review and submit. Only the prefixed variable should appear in API.
3. Select Worker and import the timeout from Shared as a pinned single entry. Pick a revision that contains the timeout.
4. Change the timeout in Shared. The preview should list Shared and API. Worker should stay at its pinned value. After publication inspect the graph, then move the Worker pin to the new revision and review the separate change.

The [connected test](flutter_check.py) also exercises nested references, secret selection, historical pins, cycle prevention, stale previews, overrides and approval before removal.

## CLI setup

For a manual run, follow [configuration setup](configuration.md) through revision 4. Use only synthetic inputs. Keep the owner session on the same laptop. Call the original queue set QUEUE. Copy its host and token entry IDs from `view QUEUE ENV` as HOST and TOKEN. Replace all uppercase placeholders below with actual IDs. If your token expires, reconnect and use `switch` for the same device.

## Connect two consumers

Run `set-new PROJECT` twice, entering test titles at the hidden prompts. Save the IDs as API and WORKER. Each starts at revision 1.

| Owner command | Expected outcome |
|---|---|
| `include API 1 ENV QUEUE live` | API revision 2 includes ordinary settings and omits the token |
| `reference API 2 ENV QUEUE live secret TOKEN --alias` | Enter `WORK_QUEUE_TOKEN` at the hidden prompt. API revision 3 includes only that additional secret |
| `reference WORKER 1 ENV QUEUE inherit config HOST` | WORKER revision 2 follows the initial pinned environment default |
| `references WORKER ENV` | Save the link ID as REF. Inspect its mode, materialized revision and latest source revision |
| `view API ENV` | The token is masked. The owner sees source IDs and revisions |
| `override QUEUE 4 HOST ENV` | Enter a new synthetic host. The update lists QUEUE revision 5 and API revision 4 |
| `view API ENV 3` | The historical view still has the old host |
| `view WORKER ENV` | The pinned consumer keeps the original host |

To include explicitly selected secrets in one step on another empty set, run `include SET 1 ENV QUEUE live TOKEN --prefix`. Enter a prefix such as `PRIMARY_`. Multiple secret IDs use a comma-separated list. New secrets are never selected automatically. An individual `reference` can select an imported ID from another consumer, subject to the same secret selection rule at each hop.

## Change policy and pin history

1. Run `preview ref-default WORKER 2 ENV live` to see which sets would receive revisions. The preview does not save anything.
2. Run `ref-default WORKER 2 ENV live`. This changes the default for this environment across the holder's project. WORKER moves to revision 3 with the current host. Explicit modes remain unchanged.
3. Run `ref-pin WORKER 3 REF QUEUE 4` to create WORKER revision 4 from the old source snapshot. Verify the result with `references WORKER ENV`.
4. Run `ref-mode WORKER 4 REF live` to follow the latest source again. Use `pinned` to capture the current source or `inherit` to use the environment policy.
5. Run `unlink WORKER 5 REF` to remove this reference. A required downstream selection must be removed or redirected first.

Use `override SET REV IMPORTED_ID ENV` to supply a consumer-specific value. A blank prompt means an empty string. Use `exclude SET REV IMPORTED_ID ENV` to omit the entry or `inherit SET REV IMPORTED_ID ENV` to resume following the reference. These operations never edit QUEUE. Use the imported ID from the consumer view.

## Check access

After the steps above, run `share API 4 INVITE CODE config.read` in the owner session. In the approved member session, `read-set API INVITE CODE --reveal` should show the host. The secret alias and value stay hidden. The same grant cannot read QUEUE, list its references or change the source. An owner may grant a separate right to consume the resolved secret or [publish a deployment](deployment.md) of the API snapshot.

Each edit or approved proposal resolves affected live references locally. A conflict, cycle, missing required selection or stale parent blocks the group of revisions. An updated consumer needs a fresh grant or publication. A frozen consumer remains usable until its own revision or access changes. Revoking a direct source grant does not withdraw a separately approved consumer snapshot. Revoke each intended access path.

The [sets API](../../core/src/main/java/io/envarin/server/ConfigResource.java) accepts signed groups of revisions from the matching CLI. Older single-packet edit clients must be upgraded. This experiment handles one holder device per graph and uses a bounded in-memory resolver. See `protocol/references-v1.md` in the client checkout for wire details and size limits.
