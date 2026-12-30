part of 'administration.dart';

Future<String> configurationTest(
  User owner,
  User partner,
  User member,
  String project,
  String env,
  String invite,
  String code,
  String identity,
  Json config,
) async {
  Future<dynamic> perform(
    User user,
    String command, {
    String? name,
    String? value,
  }) => user.admin.run(
    command.split(' '),
    (prompt) => switch (prompt) {
      'Set title: ' => 'EnvLabPrivateTitle',
      'Entry name: ' => name!,
      'New value: ' => value!,
      'Device password: ' => user.local['unlock'] as String,
      _ => throw StateError('Unexpected prompt'),
    },
  );
  final test = (await owner.run('environment $project Test'))['id'];
  final set = (await perform(owner, 'set-new $project'))['set'] as String;
  final view = 'view $set $env';
  final read = 'read-set $set $invite $code';
  Future<void> share(int rev, String rights) async {
    await owner.run('share $set $rev $invite $code $rights');
  }

  Json row(Json output, String name) =>
      (output['entries'] as List).singleWhere((r) => r['name'] == name) as Json;
  await perform(
    owner,
    'entry $set 1 config base',
    name: 'LAB_QUEUE_HOST',
    value: 'sampleBaseHost',
  );
  await perform(
    owner,
    'entry $set 2 secret base',
    name: 'LAB_QUEUE_SECRET',
    value: 'sampleBaseSecret',
  );
  final initial = await owner.run('$view --reveal') as Json;
  final host = row(initial, 'LAB_QUEUE_HOST');
  final secret = row(initial, 'LAB_QUEUE_SECRET');
  final key = secret['id'];
  final setting = host['id'];
  check(
    initial['revision'] == 3 &&
        initial['title'] == 'EnvLabPrivateTitle' &&
        host['value'] == 'sampleBaseHost',
    'Base configuration',
  );
  check(
    !secret.containsKey('value') && secret['origin'] == 'unset',
    'No automatic secret inheritance',
  );
  final head = await owner.admin.api('GET', 'sets/$set') as Json;
  final packet = head['packet'] as Json;
  await deny(owner.admin.api('PUT', 'sets/$set', packet), 400);
  await deny(owner.admin.api('PUT', 'sets/$set', {'value': 'example'}), 400);
  final modified = jsonDecode(jsonEncode(packet)) as Json;
  modified['context'][2] = '4';
  await deny(owner.admin.api('PUT', 'sets/$set', modified), 400);
  await deny(member.admin.api('GET', 'sets/$set/revisions/3'));
  await deny(member.admin.api('PUT', 'sets/$set', packet));
  await deny(owner.run('inherit $set 2 $key $env'), 409);
  await deny(member.run(view));
  await deny(partner.run('history $set'));
  await deny(member.run(read));
  await deny(
    perform(
      owner,
      'entry $set 3 config base',
      name: 'LAB_QUEUE_HOST',
      value: 'duplicate',
    ),
    0,
  );
  await owner.run('inherit $set 3 $key $env');
  check(
    row(await owner.run(view), 'LAB_QUEUE_SECRET')['redacted'] == true,
    'Default masking',
  );
  check(
    row(await owner.run('$view --reveal'), 'LAB_QUEUE_SECRET')['value'] ==
        'sampleBaseSecret',
    'Explicit inheritance',
  );
  await perform(owner, 'override $set 4 $setting $env', value: '');
  check(
    row(await owner.run(view), 'LAB_QUEUE_HOST')['value'] == '',
    'Empty override',
  );
  await owner.run('exclude $set 5 $setting $env');
  check(
    row(await owner.run(view), 'LAB_QUEUE_HOST')['origin'] == 'excluded',
    'Excluded',
  );
  await owner.run('inherit $set 6 $setting $env');
  await deny(owner.run('share $set 7 $invite wrong config.read'), 0);
  await share(7, 'config.read');
  final limited = await member.run('$read --reveal') as Json;
  check(
    (limited['entries'] as List).length == 1 &&
        row(limited, 'LAB_QUEUE_HOST')['value'] == 'sampleBaseHost',
    'Config-only projection',
  );
  await deny(
    perform(member, 'propose $set $invite $code secret $key', value: 'denied'),
  );
  await deny(
    perform(
      member,
      'propose $set $invite $code config $setting',
      value: 'denied',
    ),
  );
  final firstGrant =
      await member.admin.api('GET', 'sets/$set/grants/$invite/read') as Json;
  await share(7, 'secret.name');
  // A replay of an old signed grant must leave the new grant intact.
  await deny(
    owner.admin.api('PUT', 'sets/$set/grants/$invite', firstGrant),
    409,
  );
  final names = await member.run('$read --reveal') as Json;
  check(
    (names['entries'] as List).length == 1 &&
        !row(names, 'LAB_QUEUE_SECRET').containsKey('value'),
    'Name-only projection',
  );
  await share(7, 'secret.write');
  await deny(member.run(read));
  await deny(member.run('history $set'));
  await deny(
    perform(
      member,
      'propose $set $invite $code config $setting',
      value: 'denied',
    ),
  );
  final attempted = (await perform(
    member,
    'propose $set $invite $code secret $setting',
    value: 'wrong kind',
  ))['proposal'];
  await deny(owner.run('apply $set 7 $attempted $code'), 0);
  await owner.run('reject $set $attempted');
  final proposed = (await perform(
    member,
    'propose $set $invite $code secret $key',
    value: 'sampleOnlyProposed',
  ))['proposal'];
  check(
    (await owner.run('pending $set') as List).length == 1,
    'Pending replacement',
  );
  check(
    row(await owner.run('$view --reveal'), 'LAB_QUEUE_SECRET')['value'] ==
        'sampleBaseSecret',
    'Pending write hidden',
  );
  check(
    !(await owner.run('inspect $set $proposed $code') as Json).containsKey(
      'proposed',
    ),
    'Review redaction',
  );
  check(
    (await owner.run('inspect $set $proposed $code --reveal'))['proposed'] ==
        'sampleOnlyProposed',
    'Review',
  );
  await deny(member.run('apply $set 7 $proposed $code'));
  await owner.run('apply $set 7 $proposed $code');
  await deny(
    member.run(read),
    403,
  ); // Refreshed write-only grant still denies reads.
  await deny(owner.run('apply $set 8 $proposed $code'));
  await share(8, 'config.write,secret.read');
  final opened = await member.run('$read --reveal') as Json;
  check(
    (opened['entries'] as List).length == 1 &&
        row(opened, 'LAB_QUEUE_SECRET')['value'] == 'sampleOnlyProposed',
    'Approved secret',
  );
  check(
    row(await owner.run('$view 7 --reveal'), 'LAB_QUEUE_SECRET')['value'] ==
        'sampleBaseSecret',
    'Previous revision unchanged',
  );
  final other = await owner.run('view $set $test --reveal') as Json;
  check(
    !row(other, 'LAB_QUEUE_SECRET').containsKey('value') &&
        row(other, 'LAB_QUEUE_HOST')['value'] == 'sampleBaseHost',
    'Environment isolation',
  );
  final stale = (await perform(
    member,
    'propose $set $invite $code config $setting',
    value: 'stale',
  ))['proposal'];
  await owner.run('unshare $set $invite');
  await deny(owner.run('apply $set 8 $stale $code'));
  await deny(member.run(read));
  await share(8, 'config.write,config.read');
  await deny(owner.run('apply $set 8 $stale $code'));
  final update = (await perform(
    member,
    'propose $set $invite $code config $setting',
    value: 'updated',
  ))['proposal'];
  await owner.run('apply $set 8 $update $code');
  final refreshed = await member.run(read) as Json;
  check(
    refreshed['revision'] == 9 &&
        row(refreshed, 'LAB_QUEUE_HOST')['value'] == 'updated',
    'Published proposal refreshes existing access',
  );
  await share(9, 'config.read');
  await deny(
    owner.admin.api('PUT', 'sets/$set/grants/$invite', firstGrant),
    409,
  );
  await deny(partner.run(read));
  await deploymentTest(owner, member, set, env, invite, code, config);
  await referenceTest(owner, member, project, env, test, invite, code);
  await schemaTest(owner, member, project, env, test, invite, code, config);
  stdout.writeln('check-storage');
  check(stdin.readLineSync() == 'ok', 'Storage inspection');
  stdout.writeln('restart');
  check(stdin.readLineSync() == 'ok', 'Configuration restart');
  check(
    row(await member.run(read), 'LAB_QUEUE_HOST')['value'] == 'updated',
    'Persistence',
  );
  check(
    (await owner.run('history $set') as List).length == 9,
    'Revision history',
  );
  final dir = Directory(member.local['directory']);
  final second = await member.session.prove(
    identity,
    dir,
    'second',
    member.local['second'],
  );
  await member.session.select(identity, second);
  await deny(member.run(read));
  final original = await member.session.prove(
    identity,
    dir,
    'laptop',
    member.local['unlock'],
  );
  await member.session.select(identity, original);
  await member.run(read);
  final rotating = (await perform(owner, 'set-new $project'))['set'];
  await perform(
    owner,
    'entry $rotating 1 secret $env',
    name: 'LAB_QUEUE_SECRET',
    value: 'sampleBaseSecret',
  );
  await deny(member.run('rekey $rotating 2 chacha20'));
  await owner.run('rekey $rotating 2 chacha20');
  await owner.run('rekey $rotating 3');
  await owner.run('rollback $rotating 4 2');
  for (final version in [2, 3, 4, 5]) {
    check(
      row(
            await owner.run('view $rotating $env $version --reveal'),
            'LAB_QUEUE_SECRET',
          )['value'] ==
          'sampleBaseSecret',
      'Revision migration',
    );
  }
  await deny(member.run('crypto-health $project'));
  await deny(partner.run('crypto-health $project'));
  final health = await owner.run('crypto-health $project') as Json;
  final migrated = (health['sets'] as List).singleWhere(
    (s) => s['set'] == rotating,
  );
  check(
    migrated['suite'] == 'chacha20' &&
        migrated['revision'] == 5 &&
        migrated['prior_chacha'] == 2 &&
        migrated['environments'].single == env &&
        health['coverage']['chacha20'] == 1,
    'Scoped migration visibility',
  );
  final envHealth = (health['environments'] as List).singleWhere(
    (row) => row['environment'] == env,
  );
  check(
    envHealth['coverage']['chacha20'] == 1 &&
        (envHealth['bindings'] as List).any((b) => b['role'] == 'recipient'),
    'Environment inventory',
  );
  check(
    !RegExp(
      'LAB_QUEUE|sampleBase|EnvLabPrivateTitle|ciphertext|encapsulation|signature',
    ).hasMatch(jsonEncode(health)),
    'Sensitive inventory output',
  );
  final feed = File(
    "${Directory(owner.local['directory']).parent.path}/project.feed",
  );
  await deny(member.run('crypto-feed $project $env ${feed.path}'));
  await owner.run('crypto-feed $project $env ${feed.path}');
  stdout.writeln("check-incidents ${health['owner']['pin']}");
  check(stdin.readLineSync() == 'ok', 'Signed incident feed');
  return set;
}
