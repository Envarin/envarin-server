part of 'administration.dart';

Future<void> leasedDeployment(
  User owner,
  String project,
  String env,
  Json config,
) async {
  final lab = config['lease'] as Json;
  final trust = lab['trust'] as Json?;
  if (trust != null)
    env = (await owner.run('environment $project Attested'))['id'];
  final machine = config['identities']['workload'];
  final protected = lab.containsKey('protection');
  final dir = Directory(protected ? lab['directory'] : machine['directory']);
  final label = protected ? 'worker' : 'laptop';
  final runtime = <String, String>{
    'ENVARIN_POC_DEVICE': Platform.environment['ENVARIN_POC_DEVICE']!,
    'ENVARIN_KUBERNETES_TOKEN_FILE': lab['projected'],
    if (protected) 'ENVARIN_DEVICE_PROFILE': lab['protection'],
    if (trust != null) ...{
      'ENVARIN_QUOTE_HELPER': trust['helper'],
      'ENVARIN_AK': '0x81000011',
      'ENVARIN_PCRS': '7',
    },
  };
  final pub = protected
      ? '${dir.path}/device.public'
      : '${dir.path}/leased.public';
  final String pin;
  Future<String> provision(String directory) async {
    final result = await Process.run(
      Platform.resolvedExecutable,
      [config['cli'], 'workload', 'provision', directory, label],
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

  if (protected) {
    pin = await provision(dir.path);
    check(
      await provision(dir.path) == pin,
      'Device identity changed on restart',
    );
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
  final target = newIdentifier();
  const subject = '00000000-0000-4000-8000-000000000009';
  Future<dynamic> publish(String contact, String fingerprint) => owner.run(
    'publish $set 2 $env $target lab-leased $subject $fingerprint $contact',
  );
  Future<dynamic> enroll(String previous, String fingerprint, int key) async {
    final t = trust!;
    final file = File(t['file']);
    await file.writeAsString(
      jsonEncode({
        'pin': fingerprint,
        'ak': t['keys'][key],
        'pcrs': '7',
        'digest': key == 0 ? t['old'] : t['new'],
        'subject': subject,
        'client': 'lab-leased',
        'seconds': 45,
        'purpose': 'workload',
        'silence': key == 1 ? 30 : 300,
      }),
    );
    return owner.run('trust-device $set $env $target $previous ${file.path}');
  }

  final initial = trust == null
      ? null
      : (await enroll('initial', pin, 0))['id'];
  final issued = await publish(pub, pin);
  Future<void> fetch(String directory, dynamic record, bool allowed) async {
    final result = await Process.run(
      Platform.resolvedExecutable,
      [
        config['cli'],
        'workload',
        'fetch',
        directory,
        label,
        config['issuer'],
        config['api'],
        'lab-leased',
        record['release'],
        record['receipt'],
        newIdentifier(),
      ],
      environment: runtime,
      includeParentEnvironment: false,
    );
    check(
      result.exitCode == (allowed ? 0 : 1) &&
          (allowed ? result.stdout.trim() == 'retrieved' : result.stdout == ''),
      'Attested fetch $allowed',
    );
  }

  if (trust != null) {
    runtime['ENVARIN_AK'] = '0x81000012';
    await fetch(dir.path, issued, false);
    runtime['ENVARIN_AK'] = '0x81000011';
  }
  final release = issued['release'], receipt = issued['receipt'];
  if (trust != null) {
    final packages = File(config['cli']).parent.parent.path;
    final probe = await Process.run(
      Platform.resolvedExecutable,
      [
        '--packages=$packages/.dart_tool/package_config.json',
        Platform.script.resolve('trust_probe.dart').toFilePath(),
        dir.path,
        label,
        config['issuer'],
        config['api'],
        'lab-leased',
        release,
        receipt,
      ],
      environment: runtime,
      includeParentEnvironment: false,
    );
    check(
      probe.exitCode == 0 && probe.stdout == '' && probe.stderr == '',
      'Missing, replayed or misbound ticket',
    );
  }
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
  if (trust != null) {
    // Change the measurement after a real child starts. The CLI must stop
    // it at the next renewal, before it can exit or submit a report.
    final marker = File('${dir.path}/started');
    final supervised = await Process.start(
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
        '-c',
        'import os,sys,time; open(sys.argv[1],"x").write(str(os.getpid())); time.sleep(60)',
        marker.path,
      ],
      environment: runtime,
      includeParentEnvironment: false,
    );
    final out = supervised.stdout.transform(utf8.decoder).join();
    final err = supervised.stderr.drain<void>();
    await supervised.stdin.close();
    for (var i = 0; i < 200 && !await marker.exists(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    check(await marker.exists(), 'Workload started');
    stdout.writeln('change-pcr');
    check(stdin.readLineSync() == 'ok', 'PCR fixture');
    final code = await supervised.exitCode.timeout(const Duration(seconds: 40));
    await err;
    check(code == 1 && (await out).isEmpty, 'Workload terminated during drift');
    final child = int.parse(await marker.readAsString());
    check(
      (await Process.run('/bin/kill', ['-0', '$child'])).exitCode != 0,
      'Direct child still running after suspension',
    );
    final state = (await owner.run('trust-list $set $env')).single;
    check(state['state'] == 'suspended', 'Suspension must commit');
    await fetch(dir.path, issued, false);
    await deny(enroll(state['id'], pin, 0), 409);
    final next = trust['directory'] as String;
    runtime['ENVARIN_DEVICE_PROFILE'] = trust['profile'];
    runtime['ENVARIN_AK'] = '0x81000012';
    final newPin = await provision(next);
    await deny(enroll(initial, newPin, 1), 409);
    await enroll(state['id'], newPin, 1);
    await deny(publish(pub, pin));
    final replacement = await publish('$next/device.public', newPin);
    await fetch(next, replacement, true);
    await owner.run("withdraw $set ${replacement['release']}");
    stdout.writeln('check-trust');
    check(stdin.readLineSync() == 'ok', 'Trust history');
  } else {
    await owner.run('withdraw $set $release');
  }
}
