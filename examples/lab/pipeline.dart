part of 'administration.dart';

Future<void> pipelineTest(
  User owner,
  User member,
  String project,
  String env,
  String invite,
  String code,
  Json config,
) async {
  Future<dynamic> edit(String line) => owner.admin.run(
    line.split(' '),
    (prompt) => switch (prompt) {
      'Set title: ' => 'PIPELINE_FIXTURE',
      'Entry name: ' => 'PIPELINE_FIXTURE_TOKEN',
      'New value: ' => 'samplePipelineToken',
      'Commit message: ' => 'Review build contract',
      'Device password: ' => owner.local['unlock'] as String,
      _ => throw StateError('Unexpected prompt'),
    },
  );
  final set = (await edit('set-new $project'))['set'];
  final machine = config['identities']['pipeline'];
  final dir = Directory(machine['directory']);
  final pub = '${dir.path}/pipeline.json';
  final pin = await Workload(dir, 'laptop', machine['unlock']).publicKey(pub);
  const subject = '00000000-0000-4000-8000-000000000006';
  const client = 'lab-schema';
  final attestation = <String, String>{};
  final schema = File('${dir.path}/contract.json');
  final contract = <String, dynamic>{
    'schemaVersion': 1,
    'application': 'fixture-pipeline',
    'variables': <String, dynamic>{
      'PIPELINE_FIXTURE_TOKEN': {
        'type': 'string',
        'secret': true,
        'required': true,
        'minLength': 10,
      },
    },
  };
  final build = 'a' * 40;
  String authorize(int rev) =>
      'ci-authorize $set $rev $env $client $subject $pin $pub';
  await deny(member.run(authorize(1)));
  final grant = await owner.run(authorize(1));
  final expected = grant['owner'];
  Future<Json> submit(
    int expectedExit, {
    String? ownerPin,
    int? revision,
  }) async {
    schema.writeAsStringSync(jsonEncode(contract));
    final process = await Process.start(
      Platform.resolvedExecutable,
      [
        config['cli'],
        'ci',
        'submit',
        dir.path,
        'laptop',
        config['issuer'],
        config['api'],
        client,
        set,
        env,
        ownerPin ?? expected,
        build,
        schema.path,
        if (revision != null) ...['--revision', revision.toString()],
      ],
      environment: {
        ...attestation,
        'ENVARIN_POC_DEVICE': Platform.environment['ENVARIN_POC_DEVICE']!,
      },
      includeParentEnvironment: false,
    );
    final output = process.stdout.transform(utf8.decoder).join();
    final errors = process.stderr.transform(utf8.decoder).join();
    process.stdin.writeln(machine['unlock']);
    process.stdin.writeln(config['schema']);
    await process.stdin.close();
    final status = await process.exitCode;
    final text = await output, diagnostics = await errors;
    check(status == expectedExit, 'CI exit $status, expected $expectedExit');
    for (final value in [
      'PIPELINE_FIXTURE',
      'samplePipeline',
      'fixture-pipeline',
      machine['unlock'],
      config['schema'],
    ]) {
      check(
        !text.contains(value) && !diagnostics.contains(value),
        'Sanitized CI logs',
      );
    }
    if (status == 1) {
      check(text.isEmpty, 'No receipt on failure');
      return {};
    }
    final report = jsonDecode(text) as Json;
    check(
      report['build'] == build &&
          report['receipt'] != null &&
          diagnostics.isEmpty,
      'CI receipt',
    );
    return report;
  }

  String evidence(Json report) =>
      "${report['submission']} ${report['receipt']}";
  final issuer = Uri.parse(config['issuer']), api = Uri.parse(config['api']);
  final service = await Workload.login(issuer, api, client, config['schema']);
  final wrong = await Workload.login(
    issuer,
    api,
    'lab-deployer',
    config['deployer'],
  );
  final path = '/v1/ci/sets/$set/environments/$env';
  try {
    await deny(wrong.request('GET', path));
    await deny(service.request('GET', '/v1/sets/$set', relationship: env));
    await deny(
      service.request('GET', '/v1/ci/sets/$set/submissions', relationship: env),
    );
    await deny(
      service.request('GET', '/v1/ci/sets/$set/environments/$project'),
    );
    await submit(1, ownerPin: 'wrong');
    final initial = await submit(2);
    check(initial['compatibility'] == 'initial', 'First submission');
    await deny(member.run('ci-review $set ${evidence(initial)}'));
    await deny(owner.run("ci-review $set ${initial['submission']} wrong"), 0);
    final preview = await owner.run('ci-review $set ${evidence(initial)}');
    check(
      !preview['preview']['ready'] && preview['build'] == build,
      'Private owner preview',
    );
    final material = await owner.admin.api(
      'GET',
      "ci/sets/$set/submissions/${initial['submission']}",
    );
    final packet = material['packet'] as Json;
    await deny(service.request('POST', path, data: packet), 409);
    final altered = jsonDecode(jsonEncode(packet)) as Json;
    altered['context'][3] = 'b' * 40;
    await deny(service.request('POST', path, data: altered));
    await owner.run('ci-apply $set 1 ${evidence(initial)}');
    await submit(1);
    await owner.run(authorize(2));
    await deny(service.request('POST', path, data: packet), 409);
    if (config['lease']?['trust'] != null) {
      stdout.writeln('fleet-policy $project $env $expected');
      check(
        stdin.readLineSync() == 'ok',
        'Create local controller and independent admins',
      );
      final keys = await monitor(
        config,
        owner,
        set,
        env,
        'ci',
        client,
        subject,
        pin,
        0,
      );
      await deny(service.request('GET', path));
      await submit(1);
      attestation.addAll(keys);
      attestation.remove('ENVARIN_VERIFIER_HELPER');
      await submit(1);
      attestation.addAll(keys);
    }
    final blocked = await submit(4);
    check(blocked['status'] == 'blocked', 'Missing required deployment input');
    if (attestation.isNotEmpty) {
      final trust = config['lease']['trust'];
      stdout.writeln('advance-ci');
      check(stdin.readLineSync() == 'ok', 'Boot into approved image');
      trust['new'] = trust['updated'];
    }
    await edit('entry $set 2 secret $env');
    await owner.run(authorize(3));
    await submit(1, revision: 2);
    final ready = await submit(0, revision: 3);
    check(
      ready['status'] == 'ready' && ready['revision'] == '3',
      'Current approved schema',
    );
    if (attestation.isNotEmpty) {
      final trust = config['lease']['trust'];
      final policy = (await owner.run('trust-list $set $env') as List)
          .singleWhere((row) => row['target_id'] == trust['target']);
      check(
        policy['reason'] == 'promote' && policy['digest'] == trust['updated'],
        'Update committed',
      );
      await deny(member.run('fleet-health $set $env'));
      final plan = trust['plan'];
      await authorizeWave(owner, set, env, plan, trust['file'], 1);
      final paused = await fleetWait(owner, set, env, plan, 'pause');
      check(
        paused['released'] == 2 &&
            ['promotion-timeout', 'proof-timeout'].contains(paused['reason']),
        'Silent second wave must block the final device',
      );
      final health = await owner.run('fleet-health $set $env');
      check(
        (health['members'] as List).map((row) => row['status']).join(',') ==
            'promoted,staged,queued',
        'Central device report',
      );
      final resumed = await owner.run(
        "fleet-control $set $env resume $plan ${paused['head']}",
      );
      await deny(
        owner.run("fleet-control $set $env cancel $plan ${paused['head']}"),
        409,
      );
      final stopped = await owner.run(
        "fleet-control $set $env pause $plan ${resumed['id']}",
      );
      await owner.run("fleet-control $set $env cancel $plan ${stopped['id']}");
      final file = File(trust['file']);
      final prior = jsonDecode(await file.readAsString());
      prior['update']['digest'] = prior['digest'];
      prior['digest'] = trust['updated'];
      await file.writeAsString(jsonEncode(prior));
      await deny(
        owner.run(
          "trust-device $set $env ${policy['target_id']} ${policy['id']} ${file.path} ${file.path}.rollback",
        ),
        409,
      );
    }
    final rule = contract['variables']['PIPELINE_FIXTURE_TOKEN'];
    rule['secret'] = false;
    final weak = await submit(3);
    await deny(
      owner.run('ci-apply $set 3 ${evidence(weak)} --accept-breaking'),
      0,
    );
    rule['secret'] = true;
    rule['minLength'] = 11;
    final breaking = await submit(3);
    final review = await owner.run('ci-review $set ${evidence(breaking)}');
    check(
      review['changes'].single == 'length' && review['preview']['ready'],
      'Breaking even though current value passes',
    );
    await deny(owner.run('ci-apply $set 3 ${evidence(breaking)}'), 0);
    rule['minLength'] = 10;
    contract['variables']['PIPELINE_FIXTURE_OPTIONAL'] = {
      'type': 'boolean',
      'default': true,
    };
    final changed = await submit(2);
    check(
      changed['compatibility'] == 'compatible',
      'Compatible change still needs publication',
    );
    await owner.run('policy $env approval 1 $set');
    final pending = await edit('ci-apply $set 3 ${evidence(changed)}');
    final id = pending['change'];
    check(
      pending['status'] == 'pending' &&
          (await owner.run('readiness $set $env'))['revision'] == 3,
      'CI respects approvals',
    );
    await deny(owner.run('publish-change $set $id'), 409);
    final decision = await member.run('review-change $invite $code $id');
    await member.run(
      "vote-change $invite $code $id ${decision['receipt']} approve",
    );
    await owner.run('publish-change $set $id');
    await submit(1);
    final current = await owner.run(authorize(4));
    await submit(0);
    check(
      (await owner.run('ci-grants $set') as List)
              .where((g) => g['current'])
              .length ==
          1,
      'Only one current grant',
    );
    check(
      (await owner.run('ci-submissions $set') as List).length == 7,
      'Submissions recorded once',
    );
    await owner.run("ci-revoke $set ${current['grant']}");
    await submit(1);
    await agentTest(
      project,
      owner,
      member,
      env,
      set,
      config,
      invite,
      code,
      expected,
      '$client $subject $pin $pub',
      edit,
      (status) => submit(status),
      () async {
        rule['minLength'] = 40;
        final result = await submit(3);
        rule['minLength'] = 10;
        return result;
      },
      service,
    );
    stdout.writeln('check-pipeline');
    check(stdin.readLineSync() == 'ok', 'Pipeline storage');
  } finally {
    service.close();
    wrong.close();
  }
}

Future<Map<String, String>> monitor(
  Json config,
  User owner,
  String set,
  String env,
  String purpose,
  String client,
  String subject,
  String pin,
  int index,
) async {
  final t = config['lease']['trust'];
  final file = File(t['file']);
  String? verifier;
  if (purpose == 'ci') {
    stdout.writeln('bind-ci $pin');
    verifier = stdin.readLineSync()!;
  }
  await file.writeAsString(
    jsonEncode({
      'pin': pin,
      'ak': t['keys'][index],
      'pcrs': '7',
      'client': client,
      'subject': subject,
      'digest': t['new'],
      'seconds': 45,
      'silence': 600,
      'purpose': purpose,
      if (verifier != null) 'verifier': verifier,
    }),
  );
  final target = newIdentifier();
  await owner.run('trust-device $set $env $target initial ${file.path}');
  if (purpose == 'ci') {
    final staged = jsonDecode(await file.readAsString());
    final targets = [target];
    for (final Json reserve in t['reserve']) {
      targets.add(newIdentifier());
      await file.writeAsString(
        jsonEncode({
          ...staged as Json,
          ...reserve,
          'client': 'standby-${targets.length}',
          'subject': newIdentifier(),
        }),
      );
      await owner.run(
        'trust-device $set $env ${targets.last} initial ${file.path}',
      );
    }
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    staged['update'] = {
      'digest': t['updated'],
      'start': now - 5,
      'retire': now + 900,
    };
    await file.writeAsString(jsonEncode(staged));
    final baseline = await owner.run(
      "fleet-baseline $set $env image-2 7 ${t['new']} ${t['updated']}",
    );
    final group = await owner.run(
      "fleet-group $set $env runners ${targets.join(',')}",
    );
    final run = await owner.run(
      "fleet-rollout $set $env ${group['id']} ${baseline['id']} 1 1 0 45 ${now - 5} ${now + 900} ${file.path}.policy",
    );
    final plan = run['id'];
    t['plan'] = plan;
    t['target'] = target;
    await authorizeWave(owner, set, env, plan, file.path, 0);
    final canary = await fleetWait(owner, set, env, plan, 'wave');
    check(
      canary['released'] == 1 && canary['reason'] == 'canary',
      'Canary first',
    );
    await deny(
      owner.run(
        'fleet-export $set $env $plan ${targets.last} ${file.path}.early',
      ),
    );
    await owner.run('fleet-export $set $env $plan $target ${file.path}.signed');
    stdout.writeln('install-ci');
    check(stdin.readLineSync() == 'ok', 'Install signed baseline');
  }
  return {
    'ENVARIN_QUOTE_HELPER': t['helper'],
    if (verifier != null) 'ENVARIN_VERIFIER_HELPER': t['verifier'],
    'ENVARIN_PCRS': '7',
    'ENVARIN_AK': '0x8100001${index + 1}',
  };
}

Future<void> authorizeWave(
  User owner,
  String set,
  String env,
  String plan,
  String file,
  int released,
) async {
  final request = await owner.run(
    'fleet-request $set $env $plan $file.request$released',
  );
  check(
    request['released'] == released,
    'A governed wave must wait for a permit',
  );
  stdout.writeln('fleet-permit $released');
  check(stdin.readLineSync() == 'ok', 'Independent health and quorum');
  final action = 'fleet-authorize $set $env $plan $file.permit$released';
  await deny(owner.run('$action.invalid'));
  final wave = await owner.run(action);
  check(wave['released'] == released + 1, 'Release exactly one device');
  await deny(owner.run(action), 409);
}

Future<Json> fleetWait(
  User owner,
  String set,
  String env,
  String plan,
  String action,
) async {
  for (int i = 0; i < 140; i++) {
    final health = await owner.run('fleet-health $set $env');
    final row = (health['rollouts'] as List).singleWhere(
      (r) => r['rollout'] == plan,
    );
    if (row['action'] == action) return row;
    await Future<void>.delayed(const Duration(milliseconds: 500));
  }
  throw StateError('Expected fleet action $action');
}
