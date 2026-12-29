# Owner-approved project access

Use only synthetic data. This CLI lab uses three Keycloak accounts and an empty disposable PostgreSQL database. The test publishes one synthetic value per environment. No file containing real configuration is needed.

## Start the workspace

Use matching client and server checkouts with Java 21, Python 3.12, Rustup, Dart, Docker Compose and a browser. From the server checkout run these commands on a private terminal.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin --workspace
```

The runner displays three temporary sign-ins and a connection command. Leave it running until finished. Use separate browser profiles or sign out of Keycloak between accounts to avoid silently reusing another account's SSO session. Each new access token requires a fresh device selection. Lab tokens expire after five minutes. Reconnect and use `switch` for an already enrolled device.

For each actor, open a separate terminal in the client checkout. Replace NAME with a different directory name for each identity, such as customer, partner or recipient. Choose different synthetic passwords for the root and device.

```sh
mkdir -p .poc
./scripts/identity.sh init member .poc/NAME
./scripts/identity.sh add member .poc/NAME laptop
```

Run the connection command printed by the server lab in each terminal. Use `account` to see the current Keycloak subject UUID. Use `help` for the administration commands. Replace uppercase placeholders with the returned IDs. Use one-word labels with no spaces. The lab displays organization, project and environment names in plaintext.

## Establish three identities

1. **lab-owner** runs `organization Customer .poc/customer`. Save the organization UUID as CUSTOMER. Choose the new relationship's number from `list` and run `enroll NUMBER .poc/customer laptop`.
2. **lab-partner** runs `organization Partner .poc/partner` and `enroll NUMBER .poc/partner laptop`. Save the organization UUID as PARTNER.
3. **lab-member** runs `account` and gives the subject UUID, SUBJECT, to both administrators over a trusted channel.
4. **lab-partner** runs `invite-member PARTNER SUBJECT`. **lab-member** checks `joins`, runs `join JOIN_ID Collaborator .poc/recipient`, then `enroll NUMBER .poc/recipient laptop`. The partner can confirm the relationship with `members PARTNER`.

Organization membership and project consumption are separate decisions. For a direct relationship, use `personal NAME DIRECTORY` with its own local vault and enroll that device. Use `direct` in place of PARTNER in the environment invitation.

## Provision a device

| Actor | Command | Expected result |
|---|---|---|
| Owner | `project CUSTOMER Service` | Returns PROJECT |
| Owner | `environment PROJECT Production` | Returns ENV and binds its holder device |
| Owner | `seed PROJECT ENV` | Rust encrypts one fresh 32-byte value and seals its key for the holder |
| Owner | `invite ENV SUBJECT PARTNER` | Returns INVITE for this person through this partner |
| Member | `invitations`, then `accept INVITE` | Freezes the selected relationship and device |
| Member | `review INVITE` | The local vault checks its keys and displays a verification code and context |
| Owner | `verify INVITE CODE` | Signs the independently checked recipient binding |
| Owner | `approve INVITE CODE` | Authorizes provisioning for that exact binding |
| Owner | `provision INVITE CODE` | Rewraps the data key to the approved device |
| Member | `receive INVITE CODE` | Authenticates and opens the value locally, returns a signed acknowledgment |
| Owner | `invitations` | Shows active status after acknowledgment |

**Before verification**, the owner and member should compare the invitation, subject, organization, environment and full CODE over an independent authenticated channel. The owner must use the code supplied directly by the intended member. The code is a public fingerprint. Its source matters. The server cannot tell whether a human actually followed this procedure. The automated lab simulates that channel in its test driver.

The member can obtain the encrypted material once it is provisioned. The active state records successful acknowledgment. The CLI outputs a check result and never prints the synthetic plaintext. A replacement device needs a new invitation, verification and approval.

Once the invitation is active, continue with the [encrypted configuration walkthrough](configuration.md) before revoking access.

## Remove access

Use `cancel-join ORG JOIN_ID` for an outstanding membership invitation or `suspend ORG MEMBERSHIP` to stop an existing member. An organization owner cannot suspend its own owner membership. Use `revoke-invite INVITE` as the project owner to stop one grant or pending invitation. Use `archive PROJECT` to stop all access through a project. Revocation does not erase previously copied material.

Press Return in the workspace terminal to stop the local services. Your manually created client vaults remain on disk. A new workspace starts with empty membership and project tables.

## Scope of this experiment

- The [administration API](../../core/src/main/java/io/envarin/server/AdminResource.java) uses one owner relationship per organization. Authority derives from the selected membership and device. An invitation targets a Keycloak issuer and UUID subject. Invitations appear in the CLI with no external messages.
- The [provisioning API](../../core/src/main/java/io/envarin/server/ProvisionResource.java) serves one environment, one immutable revision and one consume permission per invitation. The laboratory uses 30-day memberships and 24-hour invitations. The invitation deadline also limits the resulting grant. One owner device performs verification, approval and provisioning. Losing that device requires a new environment in this lab.
- [Flyway V3](../../migrations/V3__project_administration.sql) stores public evidence and records successful administrative transitions in the same transaction. The database is trusted for membership state, routing, deadlines and revocation. A separate [customer witness](audit.md) can retain and verify the project event stream. Key transparency, rotation and recovery remain open for these synthetic project records.
- To reproduce the automated three-user run without manual steps, use `python3 examples/lab/run.py --client ../envarin`. The [administration scenario](administration.dart) creates organizations, memberships, projects, invitations and approvals through the APIs. The earlier, separate regression scenarios still use SQL fixtures.
