part of 'administration.dart';

Future<void> changeTest(
  User owner,
  User partner,
  User member,
  String project,
  String env,
  String invite,
  String code,
  String supplier,
) async {
  Future<dynamic> edit(
    String line, {
    String message = 'privateCommitReason',
    String value = 'sampleDraft',
  }) => owner.admin.run(
    line.split(' '),
    (prompt) => switch (prompt) {
      'Set title: ' => 'CHANGE_TEST',
      'Entry name: ' => 'CHANGE_TEST_HOST',
      'New value: ' => value,
      'Commit message: ' => message,
      'Device password: ' => owner.local['unlock'] as String,
      _ => throw StateError('Unexpected prompt'),
    },
  );
  final src = (await edit('set-new $project'))['set'];
  final consumer = (await edit('set-new $project'))['set'];
  final stage = (await owner.run('environment $project Preview'))['id'];
  await edit('entry $src 1 config base', value: 'demoOriginal');
  await owner.run('include $consumer 1 $env $src live');
  final key = (await owner.run('view $src $env'))['entries'].single['id'];
  Future<String> host() async =>
      (await owner.run('view $consumer $env'))['entries'].single['value'];
  await deny(member.run('policy $env immediate'));
  await deny(owner.run('policy $env approval 0'), 400);
  await owner.run('policy $env commit');
  check(
    (await owner.run('policy $env'))['policies'].single['mode'] == 'commit',
    'Policy readback',
  );
  await edit('override $src 2 $key $stage', value: 'demoPreview', message: '');
  await deny(edit('override $src 3 $key $env', message: '   '), 0);
  await edit('override $src 3 $key $env', value: 'demoPublished');
  final committed = (await owner.run('changes $consumer') as List).single;
  check(
    (await owner.run("change $src ${committed['id']}"))['message'] ==
        'privateCommitReason',
    'Owner reopens encrypted commit',
  );
  await owner.run('policy $env immediate');
  await owner.run('policy $env approval 2 $consumer');
  await deny(edit('override $src 4 $key $env'), 409);
  await deny(owner.run('reviewer-add $invite wrong'), 0);
  await owner.run('reviewer-add $invite $code');
  final memberId = (await member.run('account'))['subject'];
  final duplicate = (await owner.run('invite $env $memberId $supplier'))['id'];
  await member.run('accept $duplicate');
  final duplicateCode = (await member.run('review $duplicate'))['code'];
  for (final action in ['verify', 'approve', 'provision']) {
    await owner.run('$action $duplicate $duplicateCode');
  }
  await member.run('receive $duplicate $duplicateCode');
  await owner.run('reviewer-add $duplicate $duplicateCode');
  await deny(edit('override $src 4 $key $env'), 409);
  await owner.run('reviewer-remove $duplicate');
  final subject = (await partner.run('account'))['subject'];
  final second = (await owner.run('invite $env $subject $supplier'))['id'];
  await partner.run('accept $second');
  final pin = (await partner.run('review $second'))['code'];
  for (final action in ['verify', 'approve', 'provision']) {
    await owner.run('$action $second $pin');
  }
  await partner.run('receive $second $pin');
  await owner.run('reviewer-add $second $pin');
  await owner.run('policy $env approval 2 1 $consumer');
  await deny(edit('override $src 4 $key $env'), 409);
  await owner.run('policy $env approval 2 $consumer');
  final pending = await edit('override $src 4 $key $env');
  final id = pending['change'];
  check(
    pending['status'] == 'pending' && await host() == 'demoPublished',
    'Live update gated by consumer',
  );
  await deny(member.run('publish-change $src $id'));
  await deny(owner.run('review-change $invite $code $id'));
  await deny(partner.run('read-set $consumer $second $pin'));
  final review = await member.run('review-change $invite $code $id');
  check(
    review['message'] == 'privateCommitReason' &&
        review['revisions'].length == 2 &&
        !jsonEncode(review).contains('CHANGE_TEST') &&
        !jsonEncode(review).contains('sampleDraft'),
    'Redacted review',
  );
  final receipt = review['receipt'];
  await deny(member.run('vote-change $invite $code $id wrong approve'), 0);
  await member.run('vote-change $invite $code $id $receipt approve');
  await deny(member.run('vote-change $invite $code $id $receipt approve'), 409);
  await deny(owner.run('publish-change $src $id'), 409);
  check(await host() == 'demoPublished', 'No early release');
  final other = await partner.run('review-change $second $pin $id');
  await deny(partner.run('vote-change $second $pin $id $receipt approve'), 0);
  await partner.run("vote-change $second $pin $id ${other['receipt']} approve");
  stdout.writeln('restart');
  check(stdin.readLineSync() == 'ok', 'Change restart');
  final published = await owner.run('publish-change $src $id');
  check(
    published['updated'].length == 2 && await host() == 'sampleDraft',
    'Atomic publication',
  );
  await deny(owner.run('publish-change $src $id'));
  final rollback = await edit('rollback $src 5 4');
  final restore = rollback['change'];
  await deny(
    member.run('vote-change $invite $code $restore $receipt approve'),
    0,
  );
  final rejection = await member.run('review-change $invite $code $restore');
  await member.run(
    "vote-change $invite $code $restore ${rejection['receipt']} reject",
  );
  await deny(owner.run('publish-change $src $restore'));
  check(await host() == 'sampleDraft', 'Rejected rollback stays unpublished');
  await owner.run('policy $env approval 1 $consumer');
  final stale = (await edit('rollback $src 5 4'))['change'];
  final note = await partner.run('review-change $second $pin $stale');
  await partner.run(
    "vote-change $second $pin $stale ${note['receipt']} approve",
  );
  await owner.run('reviewer-remove $second');
  await deny(owner.run('publish-change $src $stale'));
  check(
    (await owner.run('change $src $stale'))['state'] == 'stale',
    'Reviewer change invalidation',
  );
  await owner.run('share $src 5 $invite $code config.write');
  final proposal = await member.admin.run(
    'propose $src $invite $code config $key'.split(' '),
    (prompt) => prompt == 'New value: '
        ? 'sampleDraftSupplier'
        : member.local['unlock'] as String,
  );
  await deny(edit("apply $src 5 ${proposal['proposal']} $code"), 409);
  await owner.run('reviewer-add $second $pin');
  final supplierChange = (await edit(
    "apply $src 5 ${proposal['proposal']} $code",
  ))['change'];
  await deny(member.run('review-change $invite $code $supplierChange'));
  await owner.run('cancel-change $src $supplierChange');
  final obsolete = (await edit('rollback $src 5 4'))['change'];
  final prior = await member.run('review-change $invite $code $obsolete');
  await member.run(
    "vote-change $invite $code $obsolete ${prior['receipt']} approve",
  );
  await edit('set-new $project');
  await deny(owner.run('publish-change $src $obsolete'));
  check(
    (await owner.run('change $src $obsolete'))['state'] == 'stale',
    'New graph invalidates approvals',
  );
  final again = (await edit('rollback $src 5 4'))['change'];
  await deny(
    member.run("vote-change $invite $code $again ${prior['receipt']} approve"),
    0,
  );
  final accepted = await member.run('review-change $invite $code $again');
  await member.run(
    "vote-change $invite $code $again ${accepted['receipt']} approve",
  );
  check(
    (await owner.run('publish-change $src $again'))['revision'] == 6 &&
        await host() == 'demoPublished',
    'Rollback creates a new revision',
  );
  stdout.writeln('check-changes');
  check(stdin.readLineSync() == 'ok', 'Protected audit records');
}
