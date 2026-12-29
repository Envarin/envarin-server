part of 'administration.dart';

Future<void> leasedDeployment(
  User owner,
  String project,
  String env,
  Json config,
) async {
  final lab = config['lease'] as Json;
  final machine = config['identities']['workload'];
  final dir = Directory(machine['directory']);
  final pub = '${dir.path}/leased.public';
  final pin = await Workload(dir, 'laptop', machine['unlock']).publicKey(pub);
  Future<dynamic> enter(String line) => owner.admin.run(
    line.split(' '),
    (prompt) => switch (prompt) {
      'Set title: ' => 'LEASE_FIXTURE',
      'Entry name: ' => 'ENVARIN_DATABASE_LEASE',
      'New value: ' => lab['binding'],
      'Device password: ' => owner.local['unlock'],
      _ => throw StateError('Unexpected lease prompt'),
    },
  );
  final set = (await enter('set-new $project'))['set'];
  await enter('entry $set 1 secret $env');
  final issued = await owner.run(
    'publish $set 2 $env ${newIdentifier()} lab-leased 00000000-0000-4000-8000-000000000009 $pin $pub',
  );
  final release = issued['release'], receipt = issued['receipt'];
  final process = await Process.start(
    Platform.resolvedExecutable,
    [
      config['cli'],
      'workload',
      'run-leased',
      dir.path,
      'laptop',
      config['issuer'],
      config['api'],
      'lab-leased',
      release,
      receipt,
      newIdentifier(),
      lab['profile'],
      '--',
      config['python'],
      lab['program'],
      lab['port'],
    ],
    environment: {
      'ENVARIN_POC_DEVICE': Platform.environment['ENVARIN_POC_DEVICE']!,
      'ENVARIN_KUBERNETES_TOKEN_FILE': lab['projected'],
    },
    includeParentEnvironment: false,
  );
  final output = process.stdout.transform(utf8.decoder).join();
  final errors = process.stderr.transform(utf8.decoder).join();
  process.stdin.writeln(machine['unlock']);
  await process.stdin.close();
  final status = await process.exitCode;
  check(
    status == 0 &&
        (await output).trim() == 'succeeded' &&
        (await errors).isEmpty,
    'Leased workload exit $status',
  );
  final record = await owner.run('reports $set $release $receipt');
  check(
    record['observations'].single['status'] == 'succeeded',
    'Leased workload evidence',
  );
  stdout.writeln('check-lease');
  check(stdin.readLineSync() == 'ok', 'Dynamic credential cleanup');
  await owner.run('withdraw $set $release');
}
