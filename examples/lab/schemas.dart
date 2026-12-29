part of 'administration.dart';

Future<void> schemaTest(
  User owner,
  User member,
  String project,
  String env,
  String test,
  String invite,
  String code,
  Json config,
) async {
  Future<dynamic> edit(String line, [String? name, String? value]) =>
      owner.admin.run(
        line.split(' '),
        (prompt) => switch (prompt) {
          'Set title: ' => 'SCHEMA_FIXTURE',
          'Entry name: ' => name!,
          'New value: ' => value!,
          'Device password: ' => owner.local['unlock'] as String,
          _ => throw StateError('Unexpected prompt'),
        },
      );
  final src = (await edit('set-new $project'))['set'];
  final set = (await edit('set-new $project'))['set'];
  await edit('entry $src 1 config base', 'SCHEMA_FIXTURE_POOL', '51');
  final key = (await owner.run('view $src $env'))['entries'].single['id'];
  await owner.run('include $set 1 $env $src live');
  final machine = config['identities']['workload'];
  final dir = Directory(machine['directory']);
  final worker = Workload(dir, 'laptop', machine['unlock']);
  final file = File('${dir.path}/contract.yaml');
  final out = File('${dir.path}/schema.json');
  const app = 'schemaVersion: 1\napplication: fixture-contract\n';
  const repo = '''variables:
  SCHEMA_FIXTURE_POOL: {type: integer, minimum: 1, maximum: 200}
  SCHEMA_FIXTURE_TOKEN: {type: string, required: true, secret: true, minLength: 8}
  SCHEMA_FIXTURE_LOG: {type: enum, values: [DEBUG, WARN], default: WARN}
''';
  Future<dynamic> install(int rev, String layer, String body) async {
    file.writeAsStringSync('$app$body');
    return owner.run('schema-import $set $rev $layer ${file.path}');
  }

  Future<Json> checkReady([String version = '']) async =>
      await owner.run('readiness $set $env$version') as Json;
  check((await checkReady())['status'] == 'unconfigured', 'Schema optional');
  file.writeAsStringSync('$app$repo');
  final preview = await owner.run('schema-check $set $env ${file.path}');
  check(
    preview['preview'] &&
        !preview['ready'] &&
        (await checkReady())['revision'] == 2,
    'Local contract preview',
  );
  await deny(member.run('schema-import $set 2 repository ${file.path}'));
  await install(2, 'repository', repo);
  await install(
    3,
    'project',
    'variables: {SCHEMA_FIXTURE_POOL: {minimum: 5, maximum: 100}}',
  );
  for (final (rule, error) in [
    ('SCHEMA_FIXTURE_POOL: {minimum: 101}', 'empty-range'),
    ('SCHEMA_FIXTURE_TOKEN: {secret: false}', 'downgrade'),
    ('SCHEMA_FIXTURE_LOG: {values: [DEBUG]}', 'invalid-default'),
  ]) {
    final blocked = await install(4, env, 'variables: {$rule}');
    check(
      blocked['issues'].single['layer'] == 'environment' &&
          blocked['issues'].single['code'] == error,
      'Conflicting constraints',
    );
  }
  const limits = 'variables: {SCHEMA_FIXTURE_POOL: {minimum: 10, maximum: 50}}';
  await install(4, env, limits);
  final failed = await checkReady();
  check(
    !failed['ready'] &&
        failed['issues'].length == 2 &&
        !jsonEncode(failed).contains('SCHEMA_FIXTURE') &&
        failed['issues'][0]['layer'] == 'environment' &&
        failed['issues'][1]['layer'] == 'repository',
    'Sanitized readiness',
  );
  final pub = '${dir.path}/schema-workload.json';
  final pin = await worker.publicKey(pub);
  const target = '12345678-1000-4000-8000-000000000003';
  const subject = '00000000-0000-4000-8000-000000000002';
  String publish(int rev) =>
      'publish $set $rev $env $target lab-deployer $subject $pin $pub';
  await deny(owner.run(publish(5)), 0);
  await deny(owner.run('export $set 5 $env json ${out.path}'), 0);
  await deny(
    owner.run('share $set 5 $invite $code config.read,export,secret.read'),
    0,
  );
  check(
    !out.existsSync() && (await owner.run('releases $set') as List).isEmpty,
    'Blocked without side effects',
  );
  await edit(
    'entry $set 5 secret $env',
    'SCHEMA_FIXTURE_TOKEN',
    'sampleSchemaToken',
  );
  await edit('override $src 2 $key base', null, '50');
  final ready = await checkReady();
  check(
    ready['ready'] &&
        ready['revision'] == 7 &&
        ready['layers']['environment'] == 5,
    'Resolved dependency',
  );
  check(
    !(await owner.run('readiness $set $test'))['ready'],
    'No secret inheritance',
  );
  await install(7, env, 'strict: true\n$limits');
  final blocked = await edit('override $src 3 $key base', null, '51');
  check(
    blocked['status'] == 'blocked' &&
        blocked['set'] == set &&
        (await owner.run('view $src $env'))['revision'] == 3,
    'Strict dependent prevents entire batch',
  );
  await owner.run('share $set 8 $invite $code config.read,export,secret.read');
  await member.run('export-grant $set 8 $invite $code json ${out.path}');
  final exported = jsonDecode(out.readAsStringSync());
  check(
    exported['SCHEMA_FIXTURE_LOG'] == 'WARN' &&
        exported['SCHEMA_FIXTURE_POOL'] == '50',
    'Validated grant with default',
  );
  final issued = await owner.run(publish(8));
  check(issued['readiness'] == 'validated', 'Signed readiness');
  final session = await Workload.login(
    Uri.parse(config['issuer']),
    Uri.parse(config['api']),
    'lab-deployer',
    config['deployer'],
  );
  try {
    final packet = await session.request(
      'GET',
      "/v1/releases/${issued['release']}",
    );
    final proof = {'workload': packet['workload'], 'packet': packet['packet']};
    final tampered = jsonDecode(jsonEncode(proof));
    tampered['packet']['context'][11] = 'unconfigured';
    await deny(owner.admin.api('POST', 'releases/sets/$set', tampered), 403);
    check(
      await worker.perform(
            session,
            issued['release'],
            issued['receipt'],
            target,
            'fetch',
          ) ==
          'retrieved',
      'Schema-bound release',
    );
    await install(
      8,
      'repository',
      repo.replaceFirst('minLength: 8', 'minLength: 12'),
    );
    await deny(owner.admin.api('POST', 'releases/sets/$set', proof), 409);
    final historical = await owner.run(
      "reports $set ${issued['release']} ${issued['receipt']}",
    );
    check(
      historical['readiness'] == 'validated' &&
          historical['current'] == false &&
          historical['evidence'] == 'unavailable',
      'Verified publication distinct from runtime evidence',
    );
    final old = (await owner.run('releases $set') as List).single;
    check(
      old['readiness'] == 'validated' &&
          old['revision'] == 8 &&
          (await checkReady(' 8'))['layers']['repository'] == 3 &&
          (await checkReady())['layers']['repository'] == 9,
      'Immutable historical schema',
    );
    final rollback = await owner.run('rollback $set 9 2');
    check(rollback['status'] == 'blocked', 'Rollback retains strict policy');
  } finally {
    session.close();
  }
}
