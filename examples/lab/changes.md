# Require a message or approval before publication

Use only synthetic data. Start from the [administration walkthrough](administration.md) with an active recipient invitation and three connected CLI sessions. Use the same trusted owner device for the entire exercise. Replace uppercase placeholders with IDs from your lab. The [automated scenario](changes.dart) exercises this flow, duplicate identities, downstream policies, restart, rejection and rollback.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

## Use the connected Flutter apps

Run `python3 examples/lab/flutter_workspace.py --client ../envarin --macos` from the server checkout, or omit `--macos` for web only. Follow the Flutter README in the client checkout to provision a recipient. The owner opens **Changes**, selects the set and environment and expands the publication rules to nominate the reviewer and configure the required votes. The reviewer opens **Review inbox** under the invited relationship. After approval, the submitting owner refreshes **Changes** and explicitly publishes. Use separate browser profiles to keep the two sessions independent.

The API uses existing V20 tables. The access list indicates reviewer assignments and the review queue reports prior decisions for the same person in the same environment. Change details expose aggregate internal and total votes, plus a prior-vote flag for the reviewer. The publication transaction independently checks quorum. Deploy the matching server and clients together.

Run `python3 examples/lab/flutter_check.py ../envarin` after `./mvnw -q verify` for the connected Dart scenario with disposable Keycloak and PostgreSQL. It covers rejection, cancellation, stale changes, device codes, repeat votes, a governed timeout update with automatic grant refresh and publication of a signed Agent enrollment.

## Inspect and restore a revision in Flutter

From the same owner device, open **History** in the project and select the set. Compare the current environment with its earlier revision. Select **Preview rollback** next to the desired version. Check the impact on all environments and dependent sets, enter a commit message and confirm. Use **Review inbox** and **Changes** to approve and publish if required. The request creates a new revision and retains the original history.

The existing owner-only `GET /v1/sets/{set}/history` route now returns the parent digest and source from each packet. It links published governed updates by matching the set, revision and complete stored packet. It never includes a decrypted note or entry. No schema or runtime grants change. Use matching server and client builds.

The connected test checks that recipients cannot fetch owner history, compares a timeout between environments and revisions, waits for approval before restoring the old timeout, checks the refreshed recipient share and rejects reuse of a stale preview.

## Enroll two reviewers

Keep the existing lab-member invitation as INVITE1 and its independently checked code as CODE1. To provision lab-partner as an additional reviewer, get that user's subject UUID with `account`. The user must act through the original partner organization relationship.

| Actor | Command |
|---|---|
| Owner | `invite ENV PARTNER_SUBJECT PARTNER` |
| Partner | `accept INVITE2`, then `review INVITE2` |
| Owner | Independently compare CODE2 and the binding with the partner |
| Owner | `verify INVITE2 CODE2`, then `approve INVITE2 CODE2`, then `provision INVITE2 CODE2` |
| Partner | `receive INVITE2 CODE2` |
| Owner | `reviewer-add INVITE1 CODE1` and `reviewer-add INVITE2 CODE2` |

These roles authorize review for that environment. No configuration share is needed. The reviewer can read the message and the affected revision summary. Keep variable names, values and sensitive operational details out of messages. Use `reviewer-remove INVITE1` to remove that review role independently.

## Apply a stricter rule to a downstream application

In the owner CLI create two sets with `set-new PROJECT`. Call them SOURCE and API. Run `entry SOURCE 1 config base` with a synthetic name and value, then `view SOURCE ENV` to get ENTRY. Run `include API 1 ENV SOURCE live`. Both sets are now at revision 2.

1. Set the environment baseline with `policy ENV commit`. Run `override SOURCE 2 ENTRY ENV`. Enter a replacement, device password, nonblank message and device password again to seal the message. Both sets advance to revision 3.
2. Run `policy ENV approval 2 API`. This adds a stricter rule for API. Check the baseline, overrides and reviewer roster with `policy ENV`.
3. Run `override SOURCE 3 ENTRY ENV`. The live dependency changes API too. Save the returned CHANGE UUID. Both current views still show revision 3.
4. Use `changes API` or `changes SOURCE` to find governed changes. Use `change SOURCE CHANGE` to open the protected message, proposed revision numbers, requirements and decision counts.

The environment baseline and all affected set rules are cumulative. `policy ENV immediate API` removes API's additional requirement while retaining the baseline. `policy ENV immediate` returns the baseline to immediate saves. Use `policy ENV approval 2 1` to require two people including one acting through the owner organization. The two partner users in this example cannot satisfy that internal minimum. Policy and roster administration takes effect immediately and invalidates outstanding changes. It is an owner privilege in this lab.

## Review and publish

Each reviewer uses their own INVITE and CODE. The receipt belongs to a particular device and change.

```text
reviews INVITE
review-change INVITE CODE CHANGE
vote-change INVITE CODE CHANGE RECEIPT approve
```

Use `reject` in place of `approve` to close the change. A second invitation or device for the same Keycloak subject cannot supply a second vote. The author of a supplier proposal cannot vote on the resulting change. If the roster cannot satisfy the remaining requirements, submission fails with a conflict.

After one approval, `publish-change SOURCE CHANGE` still fails. After the second approval the owner can run that command again. Both sets advance to revision 4 together. Use the original target set for publication and cancellation. Refresh any affected shares or workload releases separately.

## Correct or reverse a change

- Use `cancel-change SOURCE CHANGE` to close a pending change. Submit the corrected edit and collect new approvals. Earlier receipts cannot be transferred.
- Use `rollback SOURCE 4 3` to propose the earlier local values as revision 5. The client resolves live dependencies again. The owner must follow the same publication process. Historical values can include old credentials, so keep this exercise synthetic.
- Changing any head in the same project and owner-device graph makes outstanding changes stale. If the published configuration moved, inspect it and prepare a fresh change.
- A failed publication leaves the current configuration active. Check policy, quorum, proposal status and reviewer enrollment. If the token expires, reconnect and select the original relationship and device.

[Flyway V6](../../migrations/V6__configuration_changes.sql) stores policy versions, reviewer assignments, ciphertext and signed decisions. The [control service](../../core/src/main/java/io/envarin/server/ChangeControl.java) re-evaluates the publication gate within the write transaction. The matching client documents the protocol in `protocol/change-control.md`.
