part of 'administration.dart';

Future<void> agentTest(
  User owner,
  User member,
  String env,
  String set,
  Json config,
  String invite,
  String code,
  String expected,
  String pipeline,
  Future<dynamic> Function(String) edit,
  Future<Json> Function(int) submit,
  Future<Json> Function() incompatible,
  Connection service,
) async {
  final machine = config['identities']['agent'];
  final dir = Directory(machine['directory']);
  final pub = '${dir.path}/agent.public';
  final pin = await Workload(dir, 'laptop', machine['unlock']).publicKey(pub);
  const subject = '00000000-0000-4000-8000-000000000007';
  const client = 'lab-agent';
  final identity = '$client $subject $pin $pub';
  final enroll = 'agent-add $set 4 $env $identity $pipeline';
  await deny(member.run(enroll));
  await deny(edit(enroll.replaceFirst(pin, 'wrong')), 0);
  final pending = await edit(enroll);
  final id = pending['change'];
  var binding = pending['binding'];
  check(
    pending['status'] == 'pending' && pending['owner'] == expected,
    'Governed delegation',
  );
  Future<Json> run(
    int expectedExit, {
    String mode = 'refresh',
    String? ownerPin,
    bool watch = false,
  }) async {
    final process = await Process.start(
      config['agent'],
      [
        watch ? 'watch' : 'once',
        dir.path,
        'laptop',
        config['issuer'],
        config['api'],
        client,
        set,
        env,
        binding,
        ownerPin ?? expected,
        mode,
      ],
      environment: {
        'ENVARIN_POC_DEVICE': Platform.environment['ENVARIN_POC_DEVICE']!,
      },
      includeParentEnvironment: false,
    );
    final lines = process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter());
    final output = (watch ? lines.take(2) : lines).toList();
    final errors = process.stderr.transform(utf8.decoder).join();
    process.stdin.writeln(machine['unlock']);
    process.stdin.writeln(config['agent_secret']);
    await process.stdin.close();
    final List<String> records;
    try {
      records = await output.timeout(const Duration(seconds: 50));
    } finally {
      if (watch) process.kill();
    }
    final status = await process.exitCode;
    final text = records.join(), diagnostics = await errors;
    if (!watch)
      check(
        status == expectedExit,
        'Agent exit $status, expected $expectedExit',
      );
    for (final value in [
      'PIPELINE_FIXTURE',
      'samplePipeline',
      'fixture-pipeline',
      machine['unlock'],
      config['agent_secret'],
    ]) {
      check(
        !text.contains(value) && !diagnostics.contains(value),
        'Sanitized Agent logs',
      );
    }
    if (status == 1) {
      check(text.isEmpty, 'No report on failure');
      return {};
    }
    if (watch) {
      check(
        records.length == 2 &&
            jsonDecode(records.last)['operation'] == 'unchanged',
        'Watch retry',
      );
    }
    return jsonDecode(records.first) as Json;
  }

  await run(1);
  final note = await member.run('review-change $invite $code $id');
  await member.run("vote-change $invite $code $id ${note['receipt']} approve");
  await owner.run('publish-change $set $id');
  await owner.run('policy $env immediate $set');
  final reports = 'agent-status $set $env';
  check(
    (await owner.run('agents $set'))['agents'].single['id'] == binding,
    'Agent registered',
  );
  check(!(await owner.run(reports))['ready'], 'No fabricated readiness');
  await deny(member.run(reports));
  await deny(service.request('GET', '/v1/agents/sets/$set/$binding'));
  await run(1, ownerPin: 'wrong');
  await run(1, mode: 'validate');
  await submit(1);
  final workload = config['identities']['workload'];
  final worker = Workload(
    Directory(workload['directory']),
    'laptop',
    workload['unlock'],
  );
  final keyFile = '${dir.path}/release.public';
  final workerPin = await worker.publicKey(keyFile);
  final publish =
      'publish $set 5 $env 12345678-1000-4000-8000-000000000007 lab-deployer 00000000-0000-4000-8000-000000000002 $workerPin $keyFile';
  await deny(owner.run(publish), 0);
  check(
    (await run(0, watch: true))['operation'] == 'refresh',
    'Automatic CI grant',
  );
  final active = (await owner.run('ci-grants $set') as List).singleWhere(
    (g) => g['current'],
  );
  check(active['binding'] == binding, 'Grant identifies responsible Agent');
  await deny(owner.run("ci-revoke $set ${active['id']}"), 409);
  await deny(owner.run('ci-authorize $set 5 $env $pipeline'), 409);
  check((await run(0))['operation'] == 'unchanged', 'Idempotent Agent retry');
  check((await owner.run(reports))['ready'], 'Owner verified report');
  check(
    (await owner.run(publish))['readiness'] == 'validated',
    'Agent-gated publication',
  );
  final ready = await submit(0);
  check((await run(0))['operation'] == 'preview', 'Agent preview for build');
  final preview = await owner.run(
    "ci-review $set ${ready['submission']} ${ready['receipt']}",
  );
  check(
    preview['preview']['ready'] && preview['independent']['ready'],
    'Delegated issuer validated by owner',
  );
  final proposed = await incompatible();
  final review =
      "ci-review $set ${proposed['submission']} ${proposed['receipt']}";
  check(
    !(await owner.run(review)).containsKey('independent'),
    'Preview pending',
  );
  check(
    (await run(0))['operation'] == 'preview',
    'Agent checks proposed rules',
  );
  final failed = await owner.run(review);
  check(
    !failed['preview']['ready'] &&
        !failed['independent']['ready'] &&
        failed['independent']['issues'].single['code'] == 'minLength',
    'Build fails independent preview without changing deployed readiness',
  );
  check((await run(0))['operation'] == 'unchanged', 'Candidate processed once');
  final entry = (await owner.run('view $set $env'))['entries'].single['id'];
  await owner.admin.run(
    'override $set 5 $entry $env'.split(' '),
    (p) => p == 'New value: ' ? 'short' : owner.local['unlock'],
  );
  await submit(1);
  check(!(await owner.run(reports))['ready'], 'Invalidation after edit');
  check(
    (await run(2))['status'] == 'blocked',
    'Independent validation failure',
  );
  final blocked = await owner.run(reports);
  check(
    !blocked['ready'] &&
        blocked['agents'][binding]['issues'].single['code'] == 'minLength',
    'Encrypted failure details',
  );
  await submit(4);
  await edit('override $set 6 $entry $env');
  await run(0);
  await submit(0);
  await owner.run('agent-remove $set 7 $binding');
  await run(1);
  await submit(1);
  binding = (await owner.run('agent-add $set 8 $env $identity'))['binding'];
  await run(1);
  await run(0, mode: 'validate');
  await submit(1);
  check((await owner.run(reports))['ready'], 'Validation without CI authority');
  await owner.run('agent-remove $set 9 $binding');
}
