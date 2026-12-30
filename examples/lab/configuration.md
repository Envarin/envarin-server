# Share an encrypted configuration set

Use **synthetic data only**. This exercise runs in the native CLI with a matching client checkout. The server lab stores ciphertext in a disposable PostgreSQL database. The example grants a supplier permission to update a secret while keeping its name and old value private.

For an automated run, use these commands from the server checkout.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin
```

The [three-account test](configuration.dart) creates nine revisions, exercises scoped reads and writes, tries stale edits and grant replays, checks storage for known plaintext markers and restarts Quarkus. The database is removed at the end.

## Start a manual session

Follow the [administration walkthrough](administration.md) through `receive INVITE CODE` and leave the workspace running. Keep the owner and member on their original selected devices. Use the same verified CODE and replace all uppercase placeholders with the actual IDs. If a token expires, reconnect and use `switch` for the same device.

## Create the set as the owner

1. Run `set-new PROJECT` and enter a test title at the hidden prompt. Save the returned SET UUID. An empty set starts at revision 1. Use `sets PROJECT` to find the set again.
2. Run `entry SET 1 config base`. At the prompts enter `QUEUE_HOST` and `queue.example.invalid`. The current revision is now 2.
3. Run `entry SET 2 secret base`. Enter `QUEUE_TOKEN` and a synthetic value. The current revision is 3.
4. Run `view SET ENV`. The host comes from the base. The token is unset. Copy the token's opaque entry ID as ENTRY.
5. Run `inherit SET 3 ENTRY ENV`. Now `view SET ENV` shows a masked inherited secret. Use `view SET ENV --reveal` only in a private terminal. Revision 4 is ready to share.

A value prompt accepts one line. A blank line is a valid empty value. Use `override SET REV ENTRY ENV` to set a replacement, `exclude SET REV ENTRY ENV` to omit the entry and `inherit SET REV ENTRY ENV` to follow the base again. Use `base` in place of ENV for a base value change. Every successful edit advances the revision. Use the latest number for the next command.

At revision 4 you can branch into the [shared-set walkthrough](references.md) or the [deployment walkthrough](deployment.md). The shared-set example makes additional edits, so use a fresh workspace for each walkthrough if you want to follow the printed revision numbers.

## Let a supplier replace a secret

| Actor | Command | Expected result |
|---|---|---|
| Owner | `share SET 4 INVITE CODE config.read,secret.write` | Gives the verified recipient a configuration view and permission to propose a secret replacement |
| Member | `read-set SET INVITE CODE --reveal` | Shows only the host. Even the name of the secret is absent |
| Member | `propose SET INVITE CODE secret ENTRY` | Prompts for a synthetic replacement. Returns PROPOSAL |
| Owner | `pending SET` | Lists the proposal and its invitation |
| Owner | `inspect SET PROPOSAL CODE` | Shows the target entry and environment. Add `--reveal` to inspect the proposed secret |
| Owner | `apply SET 4 PROPOSAL CODE` | Creates revision 5 with an override for ENV |
| Member | `read-set SET INVITE CODE` | Reads the updated variable projection after successful owner delivery |
| Owner | `share SET 5 INVITE CODE config.read,secret.name` | Refreshes access and replaces write permission with name visibility |
| Member | `read-set SET INVITE CODE --reveal` | Shows the host and token name. The token value remains absent |
| Owner | `unshare SET INVITE` | Stops further access through this grant |

Give the member SET and ENTRY separately before the proposal. Each share replaces all previous rights for that set and invitation. Additional rights include `config.write`, `secret.read` and `export`. Export requires both read rights. A pure `secret.write` grant denies `read-set` altogether. Use `reject SET PROPOSAL` to decline a proposal without creating a revision.

## Check the result

Run `history SET` and compare `view SET ENV 4 --reveal` with `view SET ENV 5 --reveal`. The former still inherits the base. The latter uses the replacement. Use `view SET base --reveal` to check that the base stayed unchanged.

Run `grants SET` after edits. The matching owner CLI automatically replaces managed views within the configured rights after publication. New secret access requires review by default. Append `pinned` to a share for a fixed snapshot. An older pinned revision supports reads only. Raw API publications cannot create fresh views without the holder. A missed delivery or legacy grant may require explicit sharing. Old proposals cannot be applied after a grant changes. An active project invitation is also required, and its original deadline still applies.

The experiment has a single owner device, a 256-entry limit and a 48 KiB serialized plaintext limit per packet. For device loss, prepare a [customer recovery kit](../../README.md#owner-device-replacement) in Flutter in advance. Access revocation cannot erase downloaded copies. Return to the [cleanup instructions](administration.md#remove-access) when finished.
