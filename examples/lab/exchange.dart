// Two ephemeral peers in one synthetic driver. Only public pins go to the
// provisioning harness. Rust checks the receipt retained by the publisher.
import 'dart:convert';
import 'dart:io';

import 'package:envarin_crypto/envarin_crypto.dart';

Future<Json> send(
  HttpClient client,
  String method,
  String address,
  int expected, {
  String? token,
  String? relationship,
  String? form,
  Json? body,
}) async {
  final uri = Uri.parse(address);
  if (uri.scheme != 'http' || uri.host != '127.0.0.1') {
    throw StateError('Lab transport is loopback-only');
  }
  final request = await client.openUrl(method, uri);
  request.followRedirects = false;
  if (token != null) request.headers.set('Authorization', 'Bearer $token');
  if (relationship != null) {
    request.headers.set('X-Envarin-Relationship', relationship);
  }
  if (form != null) {
    request.headers.contentType = ContentType(
      'application',
      'x-www-form-urlencoded',
    );
    request.write(form);
  }
  if (body != null) {
    request.headers.contentType = ContentType.json;
    request.write(jsonEncode(body));
  }
  final response = await request.close();
  final text = await utf8.decoder.bind(response).join();
  if (response.statusCode != expected) {
    throw StateError('Unexpected HTTP status ${response.statusCode}');
  }
  return text.isEmpty ? {} : jsonDecode(text) as Json;
}

Future<void> main() async {
  final sender = await Experiment.create();
  final receiver = await Experiment.create();
  final client = HttpClient()..findProxy = (_) => 'DIRECT';
  try {
    final origin = sender.enroll();
    final target = receiver.enroll();
    stdout.writeln(jsonEncode([origin['pin'], target['pin']]));
    final settings = jsonDecode(stdin.readLineSync()!) as Json;
    Future<String> authenticate(String role) async {
      final result = await send(
        client,
        'POST',
        "${settings['issuer']}/protocol/openid-connect/token",
        200,
        form: Uri(
          queryParameters: {
            'grant_type': 'client_credentials',
            'client_id': 'lab-$role',
            'client_secret': settings[role],
          },
        ).query,
      );
      return result['access_token'] as String;
    }

    final publication = sender.publish(
      target['enrollment'],
      expectedPin: target['pin'],
    );
    await send(
      client,
      'PUT',
      settings['url'],
      201,
      token: await authenticate('publisher'),
      relationship: settings['writer'],
      body: {
        'source': origin['enrollment'],
        'target': target['enrollment'],
        ...publication,
      },
    );
    final fetched = await send(
      client,
      'GET',
      settings['url'],
      200,
      token: await authenticate('deployer'),
      relationship: settings['reader'],
    );
    final report = receiver.consume(
      fetched['source'],
      fetched['store'],
      expectedPin: origin['pin'],
      currentReceipt: publication['receipt'],
    );
    if (report['comparison'] != 'different' ||
        report['scope']['revision'] != 2) {
      throw StateError('Unexpected grant result');
    }
    stdout.writeln(
      'PASS  Fresh Dart/Rust publication and local decryption of revision 2',
    );
  } finally {
    client.close(force: true);
    receiver.close();
    sender.close();
  }
}
