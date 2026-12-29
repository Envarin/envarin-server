part of 'administration.dart';

Future<void> rotationTest(
  User owner,
  User member,
  String project,
  String env,
  String invite,
  String code,
  Json config,
) async {
  final machine = config['identities']['workload'];
  final dir = Directory(machine['directory']);
  final pub = '${dir.path}/rotation.public';
  final pin = await Workload(dir, 'laptop', machine['unlock']).publicKey(pub);
  final home = '${dir.path}/authority';
  final binding = newIdentifier();
  final setup = await Process.run(config['python'], [
    '${config['authority']}/api_keys.py',
    'init',
    home,
    binding,
  ]);
  check(setup.exitCode == 0, 'Initialize synthetic external authority');
  final adapter = [
    config['python'],
    config['rotation_adapter'],
    config['authority'],
    home,
  ];
  Future<Json> inspect() => rotationAdapter(adapter, {
    'op': 'inspect',
    'binding': binding,
    'cycle': '-',
  });
  final previous = await inspect();
  Future<dynamic> enter(String line) => owner.admin.run(
    line.split(' '),
    (prompt) => switch (prompt) {
      'Set title: ' => 'ROTATION_FIXTURE',
      'Entry name: ' => 'ROTATION_FIXTURE_KEY',
      'New value: ' => previous['value'],
      'Device password: ' => owner.local['unlock'],
      _ => throw StateError('Unexpected rotation prompt'),
    },
  );
  final source = (await enter('set-new $project'))['set'];
  final consumer = (await enter('set-new $project'))['set'];
  await enter('entry $source 1 secret $env');
  final entry = (await owner.run('view $source $env'))['entries'].single['id'];
  await owner.run('reference $consumer 1 $env $source live secret $entry');
  await owner.run('policy $env approval 1 $consumer');
  final file = File('${dir.path}/rotation-policy.json');
  final targets = [
    for (final set in [source, consumer])
      {
        'set': set,
        'id': newIdentifier(),
        'instances': [newIdentifier()],
        'client': 'lab-deployer',
        'subject': '00000000-0000-4000-8000-000000000002',
        'public_key': pub,
        'pin': pin,
        'rollout': adapter,
      },
  ];
  final secret = <String, dynamic>{
    'binding': binding,
    'set': source,
    'entry': entry,
    'provider': adapter,
    'targets': targets,
  };
  Future<void> policy() => file.writeAsString(
    jsonEncode({
      'project': project,
      'environment': env,
      'max_age_seconds': 86400,
      'secrets': [secret],
    }),
  );
  await policy();
  Future<Json> tick([String action = 'rotation-tick']) async =>
      (await owner.run('$action ${file.path}') as List).single as Json;
  check(
    (await tick('rotation-check'))['status'] == 'current',
    'Provider age before expiry',
  );
  secret['max_age_seconds'] = 1;
  await policy();
  await Future<void>.delayed(const Duration(milliseconds: 1100));
  final path = 'rotations/$source/$env/$binding';
  await deny(member.admin.api('GET', path));
  final undeclared = await owner.run(
    "publish $source 2 $env ${newIdentifier()} lab-deployer ${targets.first['subject']} $pin $pub",
  );
  check(
    (await tick())['status'] == 'blocked' &&
        (await owner.admin.api('GET', path) as Json).isEmpty,
    'Unlisted target blocks preparation',
  );
  await owner.run("withdraw $source ${undeclared['release']}");
  final pending = await tick();
  check(
    pending['status'] == 'awaiting-approval',
    'Rotation waits for consumer approval (${pending['phase']}, ${pending['status']})',
  );
  final cycle = pending['change'];
  final prior = await owner.admin.api('GET', path);
  check(
    (await tick())['change'] == cycle,
    'No duplicate replacement or approval',
  );
  final vote = await member.run('review-change $invite $code $cycle');
  await member.run(
    "vote-change $invite $code $cycle ${vote['receipt']} approve",
  );
  final rollout = await tick();
  check(
    rollout['status'] == 'awaiting-adoption' && rollout['releases'].length == 2,
    'Approved rotation publishes both sets (${rollout['phase']}, ${rollout['status']})',
  );
  await deny(
    owner.admin.api('POST', path, {'packet': prior['packet'], 'gate': []}),
    409,
  );
  final next = (await owner.run(
    'view $source $env --reveal',
  ))['entries'].single['value'];
  check(
    next != previous['value'] &&
        (await inspect())['version'] == previous['version'],
    'Both generations overlap while rolling out',
  );
  Future<void> report(int index, bool match) async {
    final t = targets[index], release = rollout['releases'][t['id']];
    final dispatch = jsonDecode(
      await File("$home/${release['release']}").readAsString(),
    );
    check(
      dispatch['receipt'] == release['receipt'] && dispatch['set'] == t['set'],
      'Scoped deployment handoff',
    );
    final process = await Process.start(
      Platform.resolvedExecutable,
      [
        config['cli'],
        'workload',
        'check',
        dir.path,
        'laptop',
        config['issuer'],
        config['api'],
        'lab-deployer',
        release['release'],
        release['receipt'],
        t['instances'].single,
      ],
      environment: {
        'ENVARIN_POC_DEVICE': Platform.environment['ENVARIN_POC_DEVICE']!,
        'ROTATION_FIXTURE_KEY': match ? next : previous['value'],
      },
      includeParentEnvironment: false,
    );
    final drains = Future.wait([
      process.stdout.drain<void>(),
      process.stderr.drain<void>(),
    ]);
    process.stdin.writeln(machine['unlock']);
    process.stdin.writeln(config['deployer']);
    await process.stdin.close();
    check(
      await process.exitCode == (match ? 0 : 2),
      'Independent workload comparison',
    );
    await drains;
  }

  await report(0, true);
  await report(1, false);
  check(
    (await tick())['status'] == 'awaiting-adoption' &&
        (await inspect())['version'] == previous['version'],
    'One mismatched consumer prevents retirement',
  );
  await report(1, true);
  final uncertain = await tick();
  check(
    uncertain['status'] == 'revocation-unconfirmed' &&
        uncertain['phase'] == 'retiring',
    'Unknown status never closes the cycle (${uncertain['phase']}, ${uncertain['status']})',
  );
  stdout.writeln('restart');
  check(stdin.readLineSync() == 'ok', 'Rotation restart');
  final completed = await tick();
  check(
    completed['status'] == 'verified' &&
        completed['cycle'] == cycle &&
        (await inspect())['value'] == next,
    'Replay after lost acknowledgement verifies both generations',
  );
  final visible = jsonEncode([
    pending,
    rollout,
    uncertain,
    completed,
    await owner.admin.api('GET', path),
  ]);
  for (final value in [
    previous['value'],
    next,
    entry,
    'ROTATION_FIXTURE_KEY',
  ]) {
    check(
      !visible.contains(value),
      'No secret, name or entry ID in rotation metadata',
    );
  }
  stdout.writeln('check-rotation');
  check(stdin.readLineSync() == 'ok', 'Encrypted rotation history');
}
