part of 'administration.dart';

Future<void> deploymentTest(
  User owner,
  User member,
  String set,
  String env,
  String invite,
  String code,
  Json config,
) async {
  final machine = config['identities']['workload'];
  final dir = Directory(machine['directory']);
  final worker = Workload(dir, 'laptop', machine['unlock']);
  final file = '${dir.path}/test.env';
  final export = 'export-grant $set 9 $invite $code docker $file';
  await deny(member.run(export));
  check(!File(file).existsSync(), 'No partial file');
  await deny(owner.run('share $set 9 $invite $code export,config.read'), 0);
  await owner.run('share $set 9 $invite $code export,config.read,secret.read');
  await member.run(export);
  check(File(file).statSync().mode & 0x1ff == 0x180, 'Private export');
  check(
    (await owner.run('verify-file $set 9 $env docker $file'))['result'] ==
        'match',
    'Exact export',
  );
  File(file).writeAsStringSync('changed');
  check(
    (await member.run(
          'verify-grant $set 9 $invite $code docker $file',
        ))['result'] ==
        'mismatch',
    'Drift',
  );
  try {
    await member.run(export);
    throw Exception('Overwritten');
  } on StateError {
    check(
      File(file).readAsStringSync() == 'changed',
      'Preserved preexisting file',
    );
  }
  await owner.run('export $set 9 $env shell $file.sh');
  check(
    File('$file.sh').readAsStringSync().contains('sampleOnlyProposed'),
    'Full owner snapshot',
  );
  final exports = await owner.run('exports $set') as List;
  check(
    exports.length == 2 &&
        exports.first['format'] == 'shell' &&
        exports.last['format'] == 'docker',
    'Only completed exports are reported',
  );
  await deny(member.run('exports $set'));
  await owner.run('share $set 9 $invite $code config.read');
  await deny(member.run(export));

  final pub = '${dir.path}/workload.json';
  final pin = await worker.publicKey(pub);
  const target = '12345678-1000-4000-8000-000000000001';
  const instance = '12345678-1000-4000-8000-000000000002';
  const subject = '00000000-0000-4000-8000-000000000002';
  final publish = 'publish $set 9 $env $target lab-deployer $subject';
  await deny(owner.run('$publish wrong $pub'), 0);
  await deny(member.run('$publish $pin $pub'));
  final issued = await owner.run('$publish $pin $pub');
  final id = issued['release'] as String;
  final receipt = issued['receipt'] as String;
  final reports = 'reports $set $id $receipt';
  check(
    (await owner.run(reports))['evidence'] == 'unavailable',
    'No evidence yet',
  );
  final issuer = Uri.parse(config['issuer']);
  final api = Uri.parse(config['api']);
  final session = await Workload.login(
    issuer,
    api,
    'lab-deployer',
    config['deployer'],
  );
  final other = await Workload.login(
    issuer,
    api,
    'lab-publisher',
    config['publisher'],
  );
  final route = '/v1/releases/$id';
  try {
    await deny(member.run(reports));
    await deny(owner.run('reports $set $id wrong'), 0);
    await deny(session.request('GET', '/v1/sets/$set', relationship: target));
    await deny(other.request('GET', route));
    await deny(worker.perform(session, id, 'wrong', instance, 'fetch'), 0);
    check(
      await worker.perform(session, id, receipt, instance, 'fetch') ==
          'retrieved',
      'Service retrieval',
    );
    check(
      (await owner.run(reports))['evidence'] == 'unavailable',
      'Retrieval alone',
    );
    final fixture = File('${dir.path}/assert.sh');
    fixture.writeAsStringSync(r'''
echo "$LAB_QUEUE_SECRET"
echo "$LAB_QUEUE_HOST" >&2
[ "$LAB_QUEUE_SECRET" = sampleOnlyProposed ] && [ "$LAB_QUEUE_HOST" = updated ] && [ -z "$UNMANAGED" ]
''');
    // Run the same command a pipeline uses, with isolated synthetic inputs.
    Future<void> invoke(
      String action,
      Map<String, String> inputs,
      int expected,
      String result,
    ) async {
      final process = await Process.start(
        Platform.resolvedExecutable,
        [
          config['cli'],
          'workload',
          action,
          dir.path,
          'laptop',
          issuer.toString(),
          api.toString(),
          'lab-deployer',
          id,
          receipt,
          instance,
          if (action == 'run') ...['--', '/bin/sh', fixture.path],
        ],
        environment: {
          'ENVARIN_POC_DEVICE': Platform.environment['ENVARIN_POC_DEVICE']!,
          'UNMANAGED': 'ignored',
          ...inputs,
        },
        includeParentEnvironment: false,
      );
      final output = process.stdout.transform(utf8.decoder).join();
      final errors = process.stderr.transform(utf8.decoder).join();
      process.stdin.writeln(machine['unlock']);
      process.stdin.writeln(config['deployer']);
      await process.stdin.close();
      check(
        await process.exitCode == expected &&
            (await output).trim() == result &&
            (await errors).isEmpty,
        'Private workload $action $result',
      );
    }

    await invoke('run', {}, 0, 'succeeded');
    await invoke(
      'check',
      {'LAB_QUEUE_HOST': 'updated', 'LAB_QUEUE_SECRET': 'sampleOnlyProposed'},
      0,
      'match',
    );
    await invoke('check', {'LAB_QUEUE_HOST': 'updated'}, 2, 'mismatch');
    await invoke(
      'check',
      {'LAB_QUEUE_HOST': 'updated', 'LAB_QUEUE_SECRET': 'wrong'},
      2,
      'mismatch',
    );
    final observed = await owner.run(reports);
    check(
      (observed['observations'] as List).map((r) => r['status']).join(',') ==
          'mismatch,mismatch,match,succeeded',
      'Protected reports',
    );
    final record = await owner.admin.api('GET', 'releases/sets/$set/$id');
    final packet = record['reports'][0] as Json;
    await deny(session.request('POST', '$route/reports', data: packet), 409);
    packet['context'][2] = target;
    await deny(session.request('POST', '$route/reports', data: packet));
    check(
      !jsonEncode(record).contains('LAB_QUEUE') &&
          !jsonEncode(record).contains('sampleOnlyProposed'),
      'Opaque reports',
    );
    final replacement = await owner.run('$publish $pin $pub');
    await deny(session.request('GET', route));
    check(
      (await owner.run(reports))['observations'][0]['status'] == 'stale',
      'Superseded release',
    );
    await owner.run("withdraw $set ${replacement['release']}");
    await deny(
      session.request('GET', "/v1/releases/${replacement['release']}"),
    );
  } finally {
    session.close();
    other.close();
  }
}
