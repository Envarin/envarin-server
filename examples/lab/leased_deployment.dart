part of 'administration.dart';

Future<void> leasedDeployment(
  User owner,
  String project,
  String env,
  Json config,
) async {
  final lab = config['lease'] as Json;
  final machine = config['identities']['workload'];
  final protected = lab.containsKey('protection');
  final dir = Directory(protected ? lab['directory'] : machine['directory']);
  final label = protected ? 'worker' : 'laptop';
  final runtime = <String, String>{
    'ENVARIN_POC_DEVICE': Platform.environment['ENVARIN_POC_DEVICE']!,
    'ENVARIN_KUBERNETES_TOKEN_FILE': lab['projected'],
    if (protected) 'ENVARIN_DEVICE_PROFILE': lab['protection'],
  };
  final pub = protected
      ? '${dir.path}/device.public'
      : '${dir.path}/leased.public';
  final String pin;
  if (protected) {
    Future<String> provision() async {
      final result = await Process.run(
        Platform.resolvedExecutable,
        [config['cli'], 'workload', 'provision', dir.path, label],
        environment: runtime,
        includeParentEnvironment: false,
      );
      check(
        result.exitCode == 0 &&
            result.stderr == '' &&
            result.stdout.trim().isNotEmpty,
        'Automatic device creation',
      );
      return result.stdout.trim();
    }

    pin = await provision();
    check(await provision() == pin, 'Device identity changed on restart');
  } else {
    pin = await Workload(dir, label, machine['unlock']).publicKey(pub);
  }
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
      label,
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
    environment: runtime,
    includeParentEnvironment: false,
  );
  final output = process.stdout.transform(utf8.decoder).join();
  final errors = process.stderr.transform(utf8.decoder).join();
  if (!protected) process.stdin.writeln(machine['unlock']);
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
