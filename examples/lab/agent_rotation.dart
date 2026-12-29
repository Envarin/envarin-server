part of 'administration.dart';

Future<void> agentRotationTest(
  User owner,
  User member,
  String project,
  String env,
  String invite,
  String code,
  Json config,
) async {
  final machine = config['identities']['agent'];
  final dir = Directory(machine['directory']);
  final pub = '${dir.path}/rotate.public';
  final pin = await Workload(dir, 'laptop', machine['unlock']).publicKey(pub);
  const subject = '00000000-0000-4000-8000-000000000007';
  final binding = newIdentifier();
  final home = '${dir.path}/managed';
  final setup = await Process.run(config['python'], [
    '${config['authority']}/api_keys.py',
    'init',
    home,
    binding,
  ]);
  check(setup.exitCode == 0, 'Initialize metadata-only authority');
  final adapter = [
    config['python'],
    config['managed_adapter'],
    config['authority'],
    home,
  ];
  Future<Json> inspect() => rotationAdapter(adapter, {
    'op': 'inspect',
    'binding': binding,
    'cycle': '-',
    'metadata_only': true,
  });
  final previous = await inspect();
  Future<dynamic> enter(String line) => owner.admin.run(
    line.split(' '),
    (prompt) => switch (prompt) {
      'Set title: ' => 'MANAGED_FIXTURE',
      'Entry name: ' => 'MANAGED_FIXTURE_TOKEN',
      'New value: ' => 'envarin-provider:$binding',
      'Device password: ' => owner.local['unlock'],
      _ => throw StateError('Unexpected managed prompt'),
    },
  );
  final set = (await enter('set-new $project'))['set'];
  await enter('entry $set 1 secret $env');
  final entry = (await owner.run('view $set $env'))['entries'].single['id'];
  final policy = File('${dir.path}/managed-policy.json');
  final instances = [newIdentifier(), newIdentifier()];
  Future<void> write(bool allowed) => policy.writeAsString(
    jsonEncode({
      'project': project,
      'set': set,
      'environment': env,
      'binding': binding,
      'entry': entry,
      'provider': adapter,
      'rollout': adapter,
      'instances': instances,
      'max_age_seconds': 86400,
      'emergency': allowed,
    }),
  );
  await write(true);
  await owner.run('policy $env approval 1 $set');
  final pending = await owner.run(
    'agent-rotate $set 2 $env lab-agent $subject $pin $pub ${policy.path}',
  );
  final id = pending['binding'];
  final change = pending['change'];
  check(pending['status'] == 'pending', 'Rotation needs owner policy approval');
  final note = await member.run('review-change $invite $code $change');
  await member.run(
    "vote-change $invite $code $change ${note['receipt']} approve",
  );
  await owner.run('publish-change $set $change');
  final anchor = await owner.run('agents $set');
  final incident = newIdentifier();
  final build = 'b' * 40;
  Future<Json> run(String op, int expected) async {
    final peer = await Process.start(
      config['agent'],
      [
        op,
        dir.path,
        'laptop',
        config['issuer'],
        config['api'],
        'lab-agent',
        set,
        env,
        id,
        anchor['owner'],
        'rotate',
        if (op == 'init') ...[
          anchor['revision'].toString(),
          anchor['anchor'],
          '1',
          '0',
        ] else
          policy.path,
        if (op == 'emergency') incident,
        if (op == 'attest') ...[build, '123-1'],
      ],
      environment: {
        'ENVARIN_POC_DEVICE': Platform.environment['ENVARIN_POC_DEVICE']!,
      },
      includeParentEnvironment: false,
    );
    final output = peer.stdout.transform(utf8.decoder).join();
    final errors = peer.stderr.transform(utf8.decoder).join();
    peer.stdin.writeln(machine['unlock']);
    if (op != 'init') peer.stdin.writeln(config['agent_secret']);
    await peer.stdin.close();
    final status = await peer.exitCode;
    final text = await output, diagnostics = await errors;
    check(
      status == expected,
      'Rotation Agent $op exit $status, expected $expected',
    );
    for (final value in [
      binding,
      entry,
      previous['version'],
      machine['unlock'],
      config['agent_secret'],
      'MANAGED_FIXTURE',
    ]) {
      check(
        !text.contains(value) && !diagnostics.contains(value),
        'Private rotation logs',
      );
    }
    return status == 1 ? {} : jsonDecode(text) as Json;
  }

  await run('init', 0);
  await write(false);
  await run('once', 1);
  await write(true);
  final interrupted = await run('once', 2);
  check(
    interrupted['phase'] == 'retiring' &&
        interrupted['status'] == 'retry' &&
        interrupted['schedule']['status'] == 'overdue',
    'Scheduled rotation after lost provider response',
  );
  final automatic = await inspect();
  check(
    automatic['version'] != previous['version'],
    'Provider committed automatic rotation',
  );
  check(
    (await run('reconcile', 2))['status'] == 'awaiting-confirmation',
    'Reconcile lost retirement',
  );
  check(
    (await run('recover', 0))['status'] == 'verified' &&
        (await inspect())['version'] == automatic['version'],
    'Recovery verifies the same candidate',
  );
  check(
    (await run('reconcile', 0))['status'] == 'consistent',
    'Read-only deployment gate',
  );
  await run('recover', 1);
  final attestation = await run('attest', 0);
  final report = File('${dir.path}/gate.json');
  final output = File('${dir.path}/output');
  Future<void> verify(String attempt, bool valid) async {
    final checkGate = await Process.run(
      config['python'],
      ['-I', config['gate']],
      environment: {
        'GATE_BIN': File(Platform.environment['ENVARIN_POC_DEVICE']!)
            .parent
            .path,
        'GATE_MODE': 'rotation',
        'GATE_JOB': id,
        'GATE_PIN': pin,
        'GATE_REV': anchor['revision'].toString(),
        'GATE_REPORT': report.path,
        'GITHUB_SHA': build,
        'GITHUB_RUN_ID': '123',
        'GITHUB_RUN_ATTEMPT': attempt,
        'GITHUB_OUTPUT': output.path,
      },
      includeParentEnvironment: false,
    );
    check((checkGate.exitCode == 0) == valid, 'GitHub gate attempt $attempt');
  }

  await report.writeAsString(jsonEncode(attestation));
  await verify('1', true);
  await verify('2', false);
  attestation['body'][4] = '123-2';
  await report.writeAsString(jsonEncode(attestation));
  await verify('2', false);
  check((await output.readAsLines()).length == 2, 'One valid gate output');
  final floor = File('${dir.path}/rotation-$id.head');
  final saved = await floor.readAsString();
  await floor.writeAsString('{}');
  await run('once', 1);
  await floor.writeAsString(saved);
  check((await run('once', 0))['status'] == 'waiting', 'Persistent due time');
  check(
    (await run('emergency', 0))['status'] == 'verified',
    'Expedited rotation',
  );
  final current = await inspect();
  check(
    automatic['version'] != current['version'] && !current.containsKey('value'),
    'Metadata-only rotation',
  );
  for (final instance in instances) {
    check(
      await File('$home/instance-$instance').exists(),
      'Managed workload installed',
    );
  }
  check(
    (await run('emergency', 0))['status'] == 'duplicate',
    'Deduplicate incident',
  );
  await owner.run('policy $env immediate $set');
  await owner.run("agent-remove $set ${anchor['revision']} $id");
  await run('once', 1);
  check(
    (await inspect())['version'] == current['version'],
    'Revocation blocks subsequent work',
  );
  stdout.writeln('check-agent-rotation');
  check(stdin.readLineSync() == 'ok', 'Encrypted scheduling evidence');
}
