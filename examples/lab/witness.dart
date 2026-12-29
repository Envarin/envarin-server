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
) async {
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
  ], 0);
  final pin = setup['pin'] as String;
  final archive = File("$dir/${setup['archive']}");
  Future<void> observe(int expected) async {
    await invoke(['witness-once', ...assignment], expected);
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
  return (
    pin: pin,
    path: archive.path,
    reader: reader['reader'] as String,
    observe: observe,
  );
}
