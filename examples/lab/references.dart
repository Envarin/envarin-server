part of 'administration.dart';

Future<void> referenceTest(
  User owner,
  User member,
  String project,
  String env,
  String test,
  String invite,
  String code,
) async {
  Future<dynamic> enter(String line, {String? name, String? value}) =>
      owner.admin.run(
        line.split(' '),
        (prompt) => switch (prompt) {
          'Set title: ' => 'REF_FIXTURE',
          'Entry name: ' || 'Entry alias: ' || 'Name prefix: ' => name!,
          'New value: ' => value!,
          'Device password: ' => owner.local['unlock'] as String,
          _ => throw StateError('Unexpected prompt'),
        },
      );
  Future<String> create() async => (await enter('set-new $project'))['set'];
  Future<Json> view(String set, [String? version]) async => await owner.run(
    'view $set $env${version == null ? "" : " $version"} --reveal',
  ) as Json;
  Json row(Json result, String name) =>
      (result['entries'] as List).singleWhere((r) => r['name'] == name) as Json;

  final src = await create(),
      api = await create(),
      worker = await create(),
      logging = await create();
  await enter(
    'entry $src 1 config base',
    name: 'REF_FIXTURE_HOST',
    value: 'sampleSharedOne',
  );
  await enter(
    'entry $src 2 secret $env',
    name: 'REF_FIXTURE_TOKEN',
    value: 'sampleSharedToken',
  );
  final initial = await view(src);
  final host = row(initial, 'REF_FIXTURE_HOST')['id'];
  final token = row(initial, 'REF_FIXTURE_TOKEN')['id'];
  await owner.run('include $api 1 $env $src live');
  final first = await view(api);
  check(first['entries'].length == 1, 'No implicit secrets');
  final imported = row(first, 'REF_FIXTURE_HOST')['id'];
  await enter(
    'reference $api 2 $env $src live secret $token --alias',
    name: 'REF_FIXTURE_ALIAS',
  );
  await enter(
    'reference $worker 1 $env $src inherit config $host --alias',
    name: 'REF_FIXTURE_FIXED',
  );
  await enter(
    'include $logging 1 $env $api live --prefix',
    name: 'demoPrefix_',
  );
  final frozen = (await owner.run(
    'references $worker $env',
  ))['references'].single;
  check(
    frozen['effective'] == 'pinned' && frozen['revision'] == 3,
    'Conservative default',
  );
  await deny(owner.run('include $src 3 $env $logging live'), 0);
  await deny(owner.run('include $api 3 $env $src live'), 0);
  await deny(owner.run('reference $api 3 $env $src live config $token'), 0);
  await deny(owner.run('reference $api 3 $test $src live secret $token'), 0);
  await deny(owner.run('delete-entry $src 3 $token'), 0);
  await deny(member.run('references $api $env'));
  await deny(member.run('include $api 3 $env $src live'));
  await owner.run('share $api 3 $invite $code config.read,config.write');
  final limited = await member.run('read-set $api $invite $code --reveal');
  check(
    limited['entries'].length == 1 && !jsonEncode(limited).contains(src),
    'No source access through consumer',
  );
  await deny(member.run('read-set $src $invite $code'));
  final request = await member.admin.run(
    'propose $api $invite $code config $imported'.split(' '),
    (prompt) => prompt == 'New value: '
        ? 'sampleSharedRejected'
        : member.local['unlock'] as String,
  );
  await deny(owner.run("apply $api 3 ${request['proposal']} $code"), 0);
  await owner.run("reject $api ${request['proposal']}");
  // Construct one real batch and try removing a downstream revision before commit.
  final head = await owner.admin.api('GET', 'sets/$src');
  final peers = await owner.admin.api('GET', 'sets/$src/peers');
  final vault = await Participant.vault(
    LabRole.member,
    'project',
    Directory(owner.local['directory']),
    'laptop',
    [owner.local['unlock']],
  );
  final Json batch;
  try {
    batch = await vault.request('config', {
      'operation': {
        'type': 'edit',
        'head': head,
        'peers': peers,
        'change': {
          'action': 'replace',
          'environment': 'base',
          'entry': host,
          'value': 'sampleSharedTwo',
        },
      },
    }) as Json;
  } finally {
    await vault.close();
  }
  final cut = jsonDecode(jsonEncode(batch)) as Json;
  check(cut['updates'].remove(logging) != null, 'Computed transitive update');
  await deny(owner.admin.api('PUT', 'sets/$src', cut));
  check(
    (await view(src))['revision'] == 3 && (await view(api))['revision'] == 3,
    'No partial commit',
  );
  final result = await owner.admin.api('PUT', 'sets/$src', batch);
  check(
    result['updated'].length == 3 && result['updated'][worker] == null,
    'Pinned unaffected',
  );
  await deny(owner.admin.api('PUT', 'sets/$src', batch), 409);
  await deny(member.run('read-set $api $invite $code'), 409);
  check(
    row(await view(api, '3'), 'REF_FIXTURE_HOST')['value'] == 'sampleSharedOne',
    'Frozen historical snapshot',
  );
  check(
    row(await view(logging), 'demoPrefix_REF_FIXTURE_HOST')['value'] ==
        'sampleSharedTwo',
    'Nested update',
  );
  check(
    row(await view(worker), 'REF_FIXTURE_FIXED')['value'] == 'sampleSharedOne',
    'Pinned',
  );
  final preview = await owner.run('preview ref-default $worker 2 $env live');
  check(
    preview['preview'] == true && preview['affected'].contains(worker),
    'Preview dependency change',
  );
  await owner.run('ref-default $worker 2 $env live');
  check(
    row(await view(worker), 'REF_FIXTURE_FIXED')['value'] == 'sampleSharedTwo',
    'Inherited live default',
  );
  check(
    (await owner.run('references $api $test'))['default'] == 'pinned',
    'Defaults isolated',
  );
  await owner.run("ref-pin $worker 3 ${frozen['id']} $src 3");
  check(
    row(await view(worker), 'REF_FIXTURE_FIXED')['value'] == 'sampleSharedOne',
    'Historical repin',
  );
  await enter(
    'entry $src 4 secret $env',
    name: 'REF_FIXTURE_OTHER',
    value: 'sampleSharedExcluded',
  );
  check(
    (await view(api))['revision'] == 4,
    'Sibling secret omitted without churn',
  );
  await owner.run('share $api 4 $invite $code config.read,export,secret.read');
  final scoped = await member.run('read-set $api $invite $code --reveal');
  check(
    scoped['entries'].length == 2 &&
        row(scoped, 'REF_FIXTURE_ALIAS')['value'] == 'sampleSharedToken' &&
        !jsonEncode(scoped).contains('REF_FIXTURE_TOKEN'),
    'Exact alias and secret selection',
  );
  final file = "${member.local['directory']}/resolved.json";
  await member.run('export-grant $api 4 $invite $code json $file');
  check(
    jsonDecode(File(file).readAsStringSync()).length == 2,
    'Complete scoped export',
  );
  await enter('override $api 4 $imported $env', value: '');
  check(
    row(await view(logging), 'demoPrefix_REF_FIXTURE_HOST')['value'] == '',
    'Empty import override',
  );
  await owner.run('exclude $api 5 $imported $env');
  check((await view(logging))['entries'].isEmpty, 'Exclusion propagates');
  await owner.run('inherit $api 6 $imported $env');
  check(
    row(await view(api), 'REF_FIXTURE_HOST')['value'] == 'sampleSharedTwo',
    'Resume inheritance',
  );
  await owner.run("ref-mode $worker 4 ${frozen['id']} live");
  final renamed = await enter(
    'rename $src 5 $host',
    name: 'REF_FIXTURE_CHANGED',
  );
  check(
    renamed['updated'][worker] == null &&
        row(await view(api), 'REF_FIXTURE_CHANGED')['id'] == imported,
    'Stable aliases and IDs',
  );
  await owner.run("unlink $worker 5 ${frozen['id']}");
  check((await view(worker))['entries'].isEmpty, 'Remove reference');
  await owner.run('share $src 6 $invite $code config.write');
  final proposed = await member.admin.run(
    'propose $src $invite $code config $host'.split(' '),
    (prompt) => prompt == 'New value: '
        ? 'sampleSharedProposal'
        : member.local['unlock'] as String,
  );
  final applied = await owner.run("apply $src 6 ${proposed['proposal']} $code");
  check(
    applied['updated'].length == 3 &&
        row(await view(logging), 'demoPrefix_REF_FIXTURE_CHANGED')['value'] ==
            'sampleSharedProposal',
    'Approved proposal refreshes downstream consumers',
  );
  check(
    applied['distribution']['refreshed'] >= 1,
    'Source grant follows approved edits',
  );
  await deny(member.run('read-set $src $invite $code'), 403);
}
