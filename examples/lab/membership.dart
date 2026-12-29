import 'dart:convert';
import 'dart:io';

import 'package:envarin_cli/connect.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;

void check(bool value, String step) {
  if (!value) throw StateError(step);
}

Future<void> denied(Future<dynamic> result, [int code = 403]) async {
  try {
    await result;
  } on ApiError catch (e) {
    check(e.status == code, 'Unexpected HTTP ${e.status} instead of $code');
    return;
  }
  throw StateError('Expected request to fail');
}

void barrier(String op) {
  stdout.writeln(op);
  check(stdin.readLineSync() == 'true', 'Missing controller acknowledgment');
}

Future<void> main() async {
  final config = jsonDecode(stdin.readLineSync()!) as Json;
  final direct = config['identities'][0] as Json;
  final supplier = config['identities'][1] as Json;
  final a = direct['id'] as String;
  final b = supplier['id'] as String;
  final path = config['path'] as String;
  Future<Connection> login() => Connection.login(
    Uri.parse(config['issuer']),
    Uri.parse(config['api']),
    browser: (link) async {
      stdout.writeln(link);
    },
  );
  var client = await login();
  Future<Json> prove(
    Json identity, {
    bool enroll = false,
    String? relationship,
  }) => client.prove(
    relationship ?? identity['id'],
    Directory(identity['directory']),
    'laptop',
    identity['unlock'],
    rootPassword: enroll ? identity['root'] : null,
  );
  Future<dynamic> read(String id) =>
      client.request('GET', path, relationship: id);
  try {
    final initial = await client.memberships();
    check(
      initial.length == 2 && initial.every((row) => row['active'] == false),
      'No implicit identity',
    );
    await denied(read(a));
    await denied(client.select(a, await prove(direct)));
    await denied(
      client.select(b, await prove(direct, enroll: true, relationship: b)),
    );
    final expired = await prove(direct, enroll: true);
    barrier('expire-challenge');
    await denied(client.select(a, expired));
    final alteredRoot = await prove(direct, enroll: true);
    alteredRoot['certificate']['ed25519'] = alteredRoot['proof']['ed25519'];
    await denied(client.select(a, alteredRoot));
    final altered = await prove(direct, enroll: true);
    altered['proof']['ml_dsa_65'] = altered['certificate']['ml_dsa_65'];
    await denied(client.select(a, altered));
    final signed = await prove(direct, enroll: true);
    final first = await client.select(a, signed);
    await denied(client.select(a, signed));
    final body = await read(a) as Json;
    await denied(client.request('PUT', path, relationship: a, data: body));
    await denied(read(b));
    await client.select(b, await prove(supplier, enroll: true));
    await denied(read(a));
    await denied(read(b));
    await denied(client.request('PUT', path, relationship: b, data: body), 409);
    await denied(client.request('GET', '/v1/me/$a/devices'));
    check(
      (await client.memberships()).singleWhere((r) => r['active'])['id'] == b,
      'Selection',
    );
    final previous = await prove(direct);
    barrier('restart');
    client.close();
    client = await login();
    await denied(client.select(a, previous));
    await denied(read(a));
    final same = await client.select(a, await prove(direct));
    check(
      first['device'] == same['device'] &&
          first['fingerprint'] == same['fingerprint'],
      'Persistent enrollment',
    );
    await read(a);
    await client.select(b, await prove(supplier));
    barrier('suspend');
    await denied(client.request('GET', '/v1/me/$b/devices'));
    await denied(client.request('PUT', path, relationship: b, data: body));
    check(
      (await client.memberships()).single['id'] == a,
      'Suspension isolation',
    );
    await client.select(a, await prove(direct));
    await read(a);
    final registered = await client.request('GET', '/v1/me/$a/devices') as List;
    check(
      registered.single['current'] == true &&
          registered.single['id'] == first['device'],
      'Current device',
    );
    await client.request('DELETE', "/v1/me/$a/devices/${first['device']}");
    await denied(read(a));
    await denied(client.select(a, await prove(direct)));
    await denied(client.select(a, await prove(direct, enroll: true)));
    barrier('expire');
    check((await client.memberships()).isEmpty, 'Expired membership');
    stdout.writeln(
      'PASS  Browser authorization code, PKCE, separate relationships, dual proofs, restart, suspension and revocation',
    );
  } finally {
    client.close();
  }
}
