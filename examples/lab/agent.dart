part of 'administration.dart';

Future<void> agentTest(
  String project,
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
  final attestation = <String, String>{};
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
    Json? init,
    int minimum = 0,
    List<String> witness = const [],
  }) async {
    final process = await Process.start(
      config['agent'],
      [
        init != null
            ? 'init'
            : watch
            ? 'watch'
            : 'once',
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
        if (init != null) ...[
          init['revision'].toString(),
          init['anchor'],
          minimum.toString(),
          '0',
          ...witness,
        ],
      ],
      environment: {
        ...attestation,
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
    if (init == null) process.stdin.writeln(config['agent_secret']);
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
  final healthPath = 'agents/sets/$set/environments/$env/health';
  Future<Json> health() async =>
      (await owner.admin.api('GET', healthPath))['jobs'][binding] as Json;
  await deny(member.admin.api('GET', healthPath));
  check(
    (await health())['heartbeat'] == null,
    'Unseen binding has no heartbeat',
  );
  check(
    (await owner.run('agents $set'))['agents'].single['id'] == binding,
    'Agent registered',
  );
  check(!(await owner.run(reports))['ready'], 'No fabricated readiness');
  await deny(member.run(reports));
  await deny(service.request('GET', '/v1/agents/sets/$set/$binding'));
  final anchor = await owner.run('agents $set') as Json;
  await run(1); // No trust on first use
  await run(0, init: anchor);
  await run(1, init: anchor);
  final login = await Workload.login(
    Uri.parse(config['issuer']),
    Uri.parse(config['api']),
    client,
    config['agent_secret'],
  );
  final Json original;
  try {
    original =
        await login.request('GET', '/v1/agents/sets/$set/$binding') as Json;
  } finally {
    login.close();
  }
  Future<Json> deliver(Json task, {String purpose = "refresh"}) async {
    final device = await Participant.vault(
      LabRole.member,
      'project',
      dir,
      'laptop',
      [machine['unlock']],
    );
    try {
      return await device.request('agent_check', {
        'assignment': {
          'issuer': config['issuer'],
          'api': config['api'],
          'client': client,
          'set': set,
          'environment': env,
          'id': binding,
          'expected': expected,
          'mode': purpose,
        },
        'task': task,
        'history': false,
      }) as Json;
    } finally {
      await device.close();
    }
  }

  for (final field in ['votes', 'release', 'policy', 'signature']) {
    final changed = jsonDecode(jsonEncode(original));
    changed['authorization'].remove(field);
    await deny(deliver(changed), 0);
  }
  final tampered = jsonDecode(jsonEncode(original));
  tampered['authorization']['votes'].clear();
  await deny(deliver(tampered), 0);
  final weakened = jsonDecode(jsonEncode(original));
  weakened['authorization']['policy']['rules'][env][0] = 0;
  await deny(deliver(weakened), 0);
  // Simulate process death after the Rust vault commits and before HTTP POST.
  final retry = await deliver(original);
  check(
    (await deliver(original))['receipt'] == retry['receipt'],
    'Stable retry across restart',
  );
  if (config['lease']?['trust'] != null) {
    final keys = await monitor(
      config,
      owner,
      set,
      env,
      'agent',
      client,
      subject,
      pin,
      1,
    );
    await run(1);
    attestation.addAll(keys);
  }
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
  await deny(
    deliver(original),
    0,
  ); // Server hid a previously acknowledged result.
  check(
    (await health())['heartbeat']['context'][4] == binding,
    'Heartbeat after CI refresh',
  );
  final checkpoint = File('${dir.path}/agent-laptop-$binding.json');
  final saved = await checkpoint.readAsString();
  final corrupt = jsonDecode(saved);
  corrupt['state']['revision'] = 1;
  await checkpoint.writeAsString(jsonEncode(corrupt));
  await run(1);
  await checkpoint.writeAsString(saved);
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
  if (attestation.isNotEmpty) {
    stdout.writeln('check-silence');
    check(stdin.readLineSync() == 'ok', 'Agent silence');
  }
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
  await deny(
    deliver(original),
    0,
  ); // Replay an old, correctly signed authorization.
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
  await owner.run('policy $env commit $set');
  await edit('override $set 7 $entry $env');
  await edit('override $set 8 $entry $env');
  check(
    (await run(0))['revision'] == '9',
    'Offline catch-up validates intervening decisions',
  );
  await owner.run('policy $env immediate $set');
  await owner.run('agent-remove $set 9 $binding');
  await run(1);
  await submit(1);
  final audit = await startWitness(
    owner,
    member,
    project,
    config,
    service,
    set,
    binding,
    env,
    expected,
  );
  await owner.run('policy $env approval 1 $set');
  final validation = await edit('agent-add $set 10 $env $identity');
  binding = validation['binding'];
  final change = validation['change'];
  final vote = await member.run('review-change $invite $code $change');
  await member.run(
    "vote-change $invite $code $change ${vote['receipt']} approve",
  );
  await owner.run('publish-change $set $change');
  await run(1);
  await run(
    0,
    init: await owner.run('agents $set'),
    mode: 'validate',
    minimum: 1,
    witness: ['--witness', audit.path, audit.pin, '300'],
  );
  await run(1, mode: 'validate'); // The witness still sees revision 10.
  await audit.observe(0);
  await run(0, mode: 'validate');
  await submit(1);
  check((await owner.run(reports))['ready'], 'Validation without CI authority');
  await owner.run('policy $env immediate $set');
  await edit('override $set 11 $entry $env');
  await audit.observe(0);
  await run(1, mode: 'validate');
  check(
    !(await owner.run(reports))['ready'],
    'Local minimum blocks a signed downgrade',
  );
  await owner.run('review-schedule $env service mandatory 1 0 $binding');
  await Future<void>.delayed(const Duration(milliseconds: 1100));
  await owner.run('review-sweep $env');
  final principal = (await owner.run('access-reviews $env') as List)
      .singleWhere(
        (r) =>
            r['category'] == 'service' &&
            r['status'] == 'escalated' &&
            (r['snapshot']['bindings'] as List).any(
              (b) => b['kind'] == 'agent' && b['id'] == binding,
            ),
      );
  final probe = await Workload.login(
    Uri.parse(config['issuer']),
    Uri.parse(config['api']),
    client,
    config['agent_secret'],
  );
  final job = '/v1/agents/sets/$set/$binding';
  try {
    if (attestation.isEmpty) {
      await probe.request(
        'GET',
        job,
      ); // Escalation alone still permits retrieval.
    } else {
      await deny(
        probe.request('GET', job),
      ); // Session alone cannot read the job.
    }
    await owner.run(
      "recertify $env service ${principal['target']} suspend ${principal['stamp']} $binding",
    );
    await deny(probe.request('GET', job));
    final suspended = (await owner.run('access-reviews $env') as List)
        .singleWhere(
          (r) =>
              r['target'] == principal['target'] && r['status'] == 'suspended',
        );
    await owner.run(
      "recertify $env service ${principal['target']} reinstate ${suspended['stamp']} $binding",
    );
    await deny(probe.request('GET', job));
  } finally {
    probe.close();
  }
  await run(1, mode: 'validate');
  await owner.run('agent-remove $set 12 $binding');
  await audit.observe(0);
  await owner.run('witness-revoke $project ${audit.reader}');
  await audit.observe(1);

  const mode = 'redistribute';
  final added = await edit('agent-redistribute $set 13 $env $identity');
  binding = added['binding'];
  final anchor2 = await owner.run('agents $set') as Json;
  await run(0, mode: mode, init: anchor2);
  await run(1, mode: 'validate');
  final read = 'read-set $set $invite $code --reveal';
  final share = 'share $set 14 $invite $code secret.read';
  await deny(owner.run('$share agent:$invite'), 0);
  await owner.run('$share agent:$binding');
  await owner.admin.run(
    'override $set 14 $entry $env'.split(' '),
    (p) => p == 'New value: ' ? 'samplePipelineChanged' : owner.local['unlock'],
  );
  check(
    (await health())['heartbeat'] == null,
    'New revision needs a fresh heartbeat',
  );
  await deny(member.run(read), 409);
  check((await run(0, mode: mode))['refreshed'] == 1, 'Unattended delivery');
  check(
    (await member.run(read))['entries'].single['value'] ==
        'samplePipelineChanged',
    'Recipient verifies Agent view',
  );
  check((await run(0, mode: mode))['refreshed'] == 0, 'No duplicate delivery');
  check(
    (await health())['heartbeat']['context'][2] == '15',
    'Signed Agent heartbeat on idle poll',
  );
  await owner.admin.run(
    'entry $set 15 secret $env'.split(' '),
    (p) => p == 'New value: '
        ? 'samplePipelineNew'
        : p == 'Entry name: '
        ? 'PIPELINE_FIXTURE_NEW'
        : owner.local['unlock'],
  );
  await edit('override $set 16 $entry $env');
  check(
    (await run(2, mode: mode))['review'] == 1,
    'New secret held through offline catch-up',
  );
  check(
    (await member.run(read))['entries'].single['name'] ==
        'PIPELINE_FIXTURE_TOKEN',
    'Withhold new names',
  );
  await edit('override $set 17 $entry $env');
  check(
    (await run(2, mode: mode))['review'] == 1,
    'Withheld secret remains pending',
  );
  final distribution = Distribution(owner.admin.api, (request) async {
    final device = await Participant.vault(
      LabRole.member,
      'project',
      Directory(owner.local['directory']),
      'laptop',
      [owner.local['unlock']],
    );
    try {
      return await device.request('config', {
        'operation': {'type': 'distribution', 'request': request},
      }) as Json;
    } finally {
      await device.close();
    }
  });
  final head18 = await owner.admin.api('GET', 'sets/$set') as Json;
  final grant18 = (await owner.run('grants $set') as List).single;
  check(
    (await distribution.pending(head18, grant18['id'])).single ==
        'PIPELINE_FIXTURE_NEW',
    'Owner verifies signed pending names',
  );
  await owner.run('share $set 18 $invite $code secret.name agent:$binding');
  await edit('override $set 18 $entry $env');
  check((await run(0, mode: mode))['refreshed'] == 1, 'Explicit review');
  final names = (await member.run(read))['entries'] as List;
  check(
    names.length == 2 && names.every((r) => r['value'] == null),
    'Names only after redistribution',
  );
  await edit('override $set 19 $entry $env');
  // Simulate a delayed POST from a genuine Agent. Test the policy and
  // withdrawal races with the original signed delivery, without re-signing.
  final delayed = await Workload.login(
    Uri.parse(config['issuer']),
    Uri.parse(config['api']),
    client,
    config['agent_secret'],
  );
  final jobPath = '/v1/agents/sets/$set/$binding';
  final parent = (await owner.run('grants $set') as List).single['id'];
  final route = '$jobPath/redistribution/$parent';
  Json? envelope;
  try {
    if (attestation.isEmpty) {
      final work = await delayed.request('GET', jobPath) as Json;
      final request = await delayed.request('GET', route) as Json;
      request.remove('input');
      envelope = (await deliver({
        ...work,
        'delivery': request,
      }, purpose: mode))['delivery'];
    }
    final policy = await distribution.settings(project, env);
    policy['rules']['sets'][set] = {'secret_updates': false};
    await distribution.save(project, env, policy);
    if (envelope != null)
      await deny(delayed.request('POST', route, data: envelope), 409);
    check(
      (await run(2, mode: mode))['failed'] == 1,
      'Policy change freezes the old delegation',
    );
    await deny(member.run(read), 409);
    await owner.run('unshare $set $invite');
    if (envelope != null)
      await deny(delayed.request('POST', route, data: envelope));
  } finally {
    delayed.close();
  }
  check(
    (await run(0, mode: mode))['refreshed'] == 0,
    'Revoked grant stays retired',
  );
  await owner.run('agent-remove $set 20 $binding');
  await run(1, mode: mode);
}
