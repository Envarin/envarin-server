import 'dart:io';

import 'package:envarin_cli/connect.dart';

Future<void> main(List<String> args) async {
  final issuer = Uri.parse(args.first);
  final api = issuer.replace(path: '/');
  final pod = args.last == 'lab-agent';
  try {
    final connection = await Workload.login(
      issuer,
      api,
      args.last,
      '',
      assertion: pod ? null : stdin.readLineSync(),
    );
    connection.close();
  } catch (_) {
    stderr.writeln('Federated authentication denied');
    exitCode = 1;
  }
}
