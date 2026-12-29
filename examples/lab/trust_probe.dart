import 'dart:io';

import 'package:envarin_cli/connect.dart';

Future<void> denied(Future<dynamic> request) async {
  try {
    await request;
  } on ApiError catch (error) {
    if (error.status == 403) return;
    rethrow;
  }
  throw StateError('Expected ticket rejection');
}

Future<void> main(List<String> args) async {
  final [dir, label, issuer, api, client, release, receipt] = args;
  final password = await MachineProtection.unlock(
    ['fetch', ...args],
    'workload',
    () => throw StateError('Password fallback'),
  );
  final machine = Workload(Directory(dir), label, password);
  Future<Connection> login() =>
      Workload.login(Uri.parse(issuer), Uri.parse(api), client, '');
  final session = await login();
  final other = await login();
  final base = '/v1/releases/$release';
  try {
    await denied(session.request('GET', base));
    final ticket = await machine.ticket(session, release, receipt, 'fetch');
    if (ticket == null) throw StateError('Missing ticket');
    await denied(other.request('GET', base, ticket: ticket));
    await denied(
      session.request(
        'POST',
        '$base/challenges/${newIdentifier()}/exit',
        ticket: ticket,
      ),
    );
    await session.request('GET', base, ticket: ticket);
    await denied(session.request('GET', base, ticket: ticket));
  } finally {
    other.close();
    session.close();
  }
}
