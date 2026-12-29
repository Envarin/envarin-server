# Interactive membership lab

Run this from the server checkout on macOS or Linux with JDK 21, Docker Compose, Python 3.12, Rustup and Dart installed. Use a matching client checkout with `scripts/connect.sh`. The interactive mode also requires a private terminal and a system browser.

```sh
./mvnw verify
python3 examples/lab/run.py --client ../envarin --interactive
```

The runner displays one temporary Keycloak username and password and two local vault paths. Keep them private and never reuse these lab passwords. The CLI launches the browser. Sign in as `lab-member`. The local callback returns control to the terminal. The test realm uses a five-minute access token. Restart the lab if it expires.

1. Run `list`. Find the numbered direct and partner relationships. The order can change between runs.
2. Enter `enroll <direct-number> <direct-vault-path> laptop` using the displayed number and path. Enter that device's password and then its relationship password. Run `devices` to see the registered ID, fingerprint and status.
3. Enroll the partner using its own number, path and passwords. Run `list` again. Only the partner should be active.
4. Enter `switch <direct-number> <direct-vault-path> laptop`. The registered device password suffices. No new browser sign-in is needed.
5. Optionally enter `revoke <device-UUID>` for a listed device. Revocation is immediate at the service and preserves enrollment history. A revoked key cannot enroll again. Local vault files are separate.
6. Enter `quit` to tear down the lab. A normal lab exit removes the disposable database, user and both temporary vaults. The CLI discards its access token. The Keycloak browser session has a separate lifetime.

The automated command `python3 examples/lab/run.py --client ../envarin` uses the real local Keycloak authorization endpoint with a test HTTP form client. It exercises two independent sign-ins, a Quarkus restart and fresh Rust processes. It checks invalid callback state, incorrect root, altered signatures, expired and reused challenges, switching, membership expiry, organization suspension, failed re-enrollment and revocation. No account password goes to the CLI or the API during sign-in.

## Identity and authorization

Keycloak is the login authority. The [realm import](envarin-realm.json) configures a public native client, [S256 PKCE](https://www.keycloak.org/docs/latest/server_admin/) and a [loopback redirect](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3) on a dynamically assigned port. The client requests an OAuth access token for the API. Password grants, implicit login, refresh tokens and service accounts are disabled for this client.

The trusted [fixture](membership.py) provisions Envarin [organization and membership rows](../../migrations/V2__interactive_membership.sql) directly in PostgreSQL. Identity is keyed by issuer and subject. A null organization represents a direct invitation. A grant names a specific membership, subject, client, project, environment, action and delivery. A membership root fingerprint is pinned through the local provisioning channel before login. This example does not import Keycloak organization claims or provide self-service organization administration.

The direct identity can fetch the frozen encrypted bundle. The partner identity has only publication permission for the same slot. A valid repeat publication gets 409 because the slot is occupied. Retrieving the bundle confers no plaintext access. The restricted-grant v1 recipient keys are separate from the member device registration keys.

## Interactive API

All endpoints require the `envarin-cli` authorized client, the `envarin.interactive` scope and a valid access token for the configured issuer and audience. No relationship is selected on first login.

| Method and path | Behavior |
|---|---|
| GET `/v1/me` | Lists current direct and organization memberships, root pins and selection flags |
| POST `/v1/me/{relationship}/challenges/{enroll or activate}` | Replaces the login's pending challenge with a 32-byte nonce valid for two minutes |
| POST `/v1/me/{relationship}/select` | Verifies the one-time member-v1 response. Enrollment returns 201, activation returns 200. Only success replaces the active identity. |
| GET `/v1/me/{relationship}/devices` | Lists registered fingerprints and revocation status for the selected membership |
| DELETE `/v1/me/{relationship}/devices/{device}` | Revokes the device in the selected membership. Returns 204 on success. |

The [verifier](../../core/src/main/java/io/envarin/server/MemberProof.java) checks Ed25519 and ML-DSA-65 via Bouncy Castle. The server persists public evidence and independent key fingerprints. A new access-token ID requires a fresh selection. Every protected operation rechecks the relevant membership, parent organization and device state. Expired selection and challenge rows are ignored. Production cleanup and retention policy remain open.

The test trusts the enrollment harness, the user host and PostgreSQL. The server sees organization and relationship display names, identifiers, public keys, signatures and selection timing. Active selection is bound to the bearer token. A copied active token can be used until expiry or revocation of the underlying authority. There is no per-request device signature or hardware attestation. The [independent witness](audit.md) covers project events. Login and device-selection events remain outside this stream. Local revocation and server revocation are independent. This lab does not authorize any production use.
