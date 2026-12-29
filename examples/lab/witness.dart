part of 'administration.dart';

typedef TestWitness = ({
  String pin,
  String path,
  String reader,
  Future<void> Function(int) observe,
});

Future<TestWitness> startWitness(
  User owner,
  User member,
  String project,
  Json config,
  Connection ci,
  String set,
  String binding,
  String env,
  String ownerPin,
) async {
  final attestation = <String, String>{};
  final identity = config['identities']['witness'];
  final dir = identity['directory'];
  const client = 'lab-witness';
  const subject = '00000000-0000-4000-8000-000000000008';
  final add = 'witness-add $project $client $subject';
  await deny(member.run(add));
  final reader = await owner.run(add);
  final anchor = reader['anchor'];
  final session = await Workload.login(
    Uri.parse(config['issuer']),
    Uri.parse(config['api']),
    client,
    config['witness_secret'],
  );
  try {
    await deny(session.request('GET', '/v1/agents/sets/$set/$binding'));
    await deny(session.request('GET', '/v1/audit/$set/events/0/0'));
    await deny(ci.request('GET', '/v1/audit/$project/events/0/0'));
  } finally {
    session.close();
  }
  Future<Json> invoke(
    List<String> args,
    int expected, {
    bool offline = false,
  }) async {
    final proc = await Process.start(
      config['agent'],
      args,
      environment: {
        ...attestation,
        'ENVARIN_POC_DEVICE': Platform.environment['ENVARIN_POC_DEVICE']!,
      },
      includeParentEnvironment: false,
    );
    final output = proc.stdout.transform(utf8.decoder).join();
    final errors = proc.stderr.transform(utf8.decoder).join();
    if (!offline) {
      proc.stdin.writeln(identity['unlock']);
      if (args.first != 'witness-init')
        proc.stdin.writeln(config['witness_secret']);
    }
    await proc.stdin.close();
    final result = await proc.exitCode;
    final text = await output, diagnostic = await errors;
    check(
      result == expected,
      'Witness ${args.first} exit $result, expected $expected',
    );
    for (final value in [
      identity['unlock'],
      config['witness_secret'],
      'PIPELINE_FIXTURE',
      'samplePipeline',
    ]) {
      check(
        !text.contains(value) && !diagnostic.contains(value),
        'Witness diagnostics redacted',
      );
    }
    return text.isEmpty ? {} : jsonDecode(text) as Json;
  }

  final assignment = <String>[
    dir,
    'laptop',
    config['issuer'],
    config['api'],
    client,
    project,
  ];
  final setup = await invoke([
    'witness-init',
    ...assignment,
    anchor['height'].toString(),
    anchor['root'],
    ownerPin,
  ], 0);
  final pin = setup['pin'] as String;
  final archive = File("$dir/${setup['archive']}");
  Future<void> observe(int expected) async {
    await invoke(['witness-once', ...assignment], expected);
  }

  if (config['lease']?['trust'] != null) {
    final device = Workload(Directory(dir), 'laptop', identity['unlock']);
    final contact = await device.publicKey('$dir/witness.public');
    final keys = await monitor(
      config,
      owner,
      set,
      env,
      'witness',
      client,
      subject,
      contact,
      2,
    );
    await observe(1);
    attestation.addAll(keys);
  }
  await observe(0);
  final snapshot = await archive.readAsString();
  final prior = await archive.copy('$dir/prior.jsonl');
  check(
    !snapshot.contains('PIPELINE_FIXTURE') &&
        !snapshot.contains('samplePipeline') &&
        !snapshot.contains('fixture-pipeline'),
    'No configuration in witness archive',
  );
  Future<void> verify(
    String path,
    int expected, {
    String? previous,
    String? key,
  }) async {
    await invoke(
      [
        'audit-verify',
        project,
        path,
        key ?? pin,
        '300',
        if (previous != null) ...[previous, pin],
      ],
      expected,
      offline: true,
    );
  }

  await verify(archive.path, 0);
  await verify(archive.path, 2, key: 'wrong');
  await verify('$dir/absent', 1);
  final changed = File('$dir/changed.jsonl');
  await changed.writeAsString(
    snapshot.replaceFirst('create-project', 'altered-project'),
  );
  await verify(changed.path, 2);
  final lines = LineSplitter.split(snapshot).toList();
  await changed.writeAsString('${lines.take(lines.length - 1).join("\n")}\n');
  await verify(changed.path, 2);
  lines.removeAt(2);
  await changed.writeAsString('${lines.join("\n")}\n');
  await verify(changed.path, 2);
  stdout.writeln('alter-audit');
  check(stdin.readLineSync() == 'ok', 'Tamper fixture');
  await observe(2);
  check(
    await archive.readAsString() == snapshot,
    'Keep the last verified evidence after tampering',
  );
  stdout.writeln('restore-audit');
  check(stdin.readLineSync() == 'ok', 'Restore fixture');
  await observe(0);
  await verify(archive.path, 0, previous: prior.path);
  final detached = File('$dir/receipt.json');
  await detached.writeAsString(lines.first);
  await verify(archive.path, 0, previous: detached.path);
  stdout.writeln('alter-threshold');
  check(stdin.readLineSync() == 'ok', 'Change threshold fixture');
  await observe(2);
  stdout.writeln('restore-threshold');
  check(stdin.readLineSync() == 'ok', 'Restore threshold fixture');
  await observe(0);
  await verify(prior.path, 2, previous: archive.path);
  final spare = (await owner.run(
    'witness-add $project recovery-drill $subject',
  ))['reader'];
  final scope = '$project $env';
  final policy = 'audit-retention $scope';
  final other = (await owner.run('environment $project AuditIsolation'))['id'];
  stdout.writeln('age-events $env $other');
  check(stdin.readLineSync() == 'ok', 'Synthetic aging');
  await deny(member.run('$policy 7'));
  await deny(member.run('audit-hold $scope'));
  check((await owner.run(policy))['days'] == null, 'Default retain forever');
  await deny(owner.run('$policy 0'), 0);
  await owner.run('$policy 7');
  await deny(owner.run('$policy 6'), 409);
  await observe(0);
  stdout.writeln('recovery-base $project $pin $spare');
  check(stdin.readLineSync() == 'ok', 'Encrypted base backup');
  final frozen = await archive.copy('$dir/frozen.jsonl');
  final expire = 'audit-expire $scope ${frozen.path} $pin';
  await deny(member.run(expire));
  await deny(owner.run('audit-expire $scope ${frozen.path} $ownerPin'), 0);
  final peer = await Participant.vault(
    LabRole.member,
    'project',
    Directory(owner.local['directory']),
    'laptop',
    [owner.local['unlock']],
  );
  final Json pending;
  try {
    pending = await peer.request('audit_decide', {
      'id': newIdentifier(),
      'project': project,
      'env': env,
      'action': 'expire',
      'arg': '-',
      'previous': (await owner.run(policy))['previous'],
      'archive': frozen.path,
      'pin': pin,
    }) as Json;
  } finally {
    await peer.close();
  }
  final route = 'audit/$project/retention/$env';
  final modified = jsonDecode(jsonEncode(pending)) as Json;
  modified['fields'][6] = '3';
  await deny(owner.admin.api('POST', route, modified));
  stdout.writeln('alter-expiring');
  check(
    stdin.readLineSync() == 'ok',
    'Change eligible source after authorization',
  );
  await deny(owner.admin.api('POST', route, pending), 409);
  stdout.writeln('restore-expiring');
  check(
    stdin.readLineSync() == 'ok',
    'Manifest mismatch rolls back all source removals',
  );
  await observe(0);
  final hold1 = (await owner.run('audit-hold $scope'))['previous'];
  final hold2 = (await owner.run('audit-hold $scope'))['previous'];
  await deny(owner.admin.api('POST', route, pending), 409);
  await deny(owner.run('audit-release $project $other $hold1'), 409);
  await owner.run('audit-release $scope $hold1');
  await deny(owner.run('audit-release $scope $hold1'), 409);
  await observe(0);
  final held = await archive.copy('$dir/held.jsonl');
  await deny(owner.run('audit-expire $scope ${held.path} $pin'), 0);
  check(
    (await owner.run(policy))['holds'].single == hold2,
    'Independent holds',
  );
  await owner.run('audit-release $scope $hold2');
  await deny(owner.admin.api('POST', route, pending), 409);
  await deny(owner.run(expire), 0);
  await observe(0);
  final segment = await archive.copy('$dir/segment.jsonl');
  final state = await owner.run('audit-expire $scope ${segment.path} $pin');
  final decision = state['previous'];
  check(
    state['expired'] == 2 && state['holds'].isEmpty,
    'Only eligible records expired',
  );
  check(
    (await owner.run('audit-retention $project $other'))['expired'] == 0,
    'Environment isolation',
  );
  stdout.writeln('check-expiration');
  check(stdin.readLineSync() == 'ok', 'Sources expired');
  await observe(0);
  await verify(archive.path, 0, previous: frozen.path);
  await verify(segment.path, 2, previous: archive.path);
  Future<Json> checkSegment(String path, int expected) => invoke(
    ['audit-verify', project, archive.path, pin, '300', path, pin, decision],
    expected,
    offline: true,
  );
  final saved = File("${owner.local['directory']}/${state['archive']}");
  check(saved.path.endsWith('/retained-$decision.jsonl'), 'Owner archive ID');
  final report = await checkSegment(saved.path, 0);
  check(
    report['authorizedExpirations'] == 2 &&
        report['verifiedSegment'] == decision &&
        report['coverage'] == 'commitments-only-for-expired',
    'Authorized loss and exact archive',
  );
  stdout.writeln('alter-expiration');
  check(stdin.readLineSync() == 'ok', 'Change retained proof');
  final intact = await archive.readAsString();
  await observe(2);
  check(
    await archive.readAsString() == intact,
    'Reject tampered compact proof',
  );
  stdout.writeln('restore-expiration');
  check(stdin.readLineSync() == 'ok', 'Restore retained proof');
  await observe(0);
  await checkSegment(segment.path, 0);
  await owner.run('witness-revoke $project $spare');
  await observe(0);
  stdout.writeln('recovery-restore');
  check(stdin.readLineSync() == 'ok', 'Differential restoration');
  await checkSegment(frozen.path, 2);
  await checkSegment(detached.path, 2);
  await checkSegment('$dir/absent', 1);
  final current = await archive.readAsLines();
  final index = current.indexWhere((l) => l.startsWith('["expired"'));
  final compact = jsonDecode(current[index]) as List;
  compact[5] = other;
  current[index] = jsonEncode(compact);
  await changed.writeAsString('${current.join("\n")}\n');
  await verify(changed.path, 2);
  await deny(owner.run('audit-expire $scope ${archive.path} $pin'), 0);
  return (
    pin: pin,
    path: archive.path,
    reader: reader['reader'] as String,
    observe: observe,
  );
}
