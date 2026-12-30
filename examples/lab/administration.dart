import 'dart:convert';
import 'dart:io';

import 'package:envarin_cli/connect.dart';
import 'package:envarin_cli/rotation_policy.dart';
import 'package:envarin_crypto/distribution.dart';
import 'package:envarin_crypto/envarin_crypto.dart' show Json;
import 'package:envarin_crypto/scenario.dart'
    show Rejected, Participant, LabRole;

part 'configuration.dart';
part 'deployment.dart';
part 'leased_deployment.dart';
part 'rotation.dart';
part 'agent_rotation.dart';
part 'references.dart';
part 'schemas.dart';
part 'changes.dart';
part 'pipeline.dart';
part 'agent.dart';
part 'witness.dart';

void check(bool valid, String step) {
  if (!valid) throw StateError(step);
}

Future<void> deny(Future<dynamic> result, [int status = 403]) async {
  try {
    await result;
  } on ApiError catch (e) {
    check(e.status == status, 'Expected HTTP $status, received ${e.status}');
    return;
  } on Rejected {
    if (status == 0) return;
    rethrow;
  }
  throw StateError('Expected denial');
}

class User {
  final Connection session;
  final Administration admin;
  final Json local;
  User(this.session, this.local) : admin = Administration(session);

  Future<dynamic> run(String line) => admin.run(
    line.split(' '),
    (prompt) => local[prompt.startsWith('Device') ? 'unlock' : 'root'],
  );
  Future<void> enroll(String membership) async {
    final directory = Directory(local['directory']);
    final proof = await session.prove(
      membership,
      directory,
      'laptop',
      local['unlock'],
      rootPassword: local['root'],
    );
    admin.bind(await session.select(membership, proof), directory, 'laptop');
  }
}

Future<void> main() async {
  final config = jsonDecode(stdin.readLineSync()!) as Json;
  final users = <User>[];
  Future<User> login(String role) async {
    final session = await Connection.login(
      Uri.parse(config['issuer']),
      Uri.parse(config['api']),
      browser: (link) async {
        stdout.writeln('$role $link');
      },
    );
    final user = User(session, config['identities'][role]);
    users.add(user);
    return user;
  }

  Future<User> reactivate(String role, String membership) async {
    final user = await login(role);
    final directory = Directory(user.local['directory']);
    final proof = await user.session.prove(
      membership,
      directory,
      'laptop',
      user.local['unlock'],
    );
    user.admin.bind(
      await user.session.select(membership, proof),
      directory,
      'laptop',
    );
    return user;
  }

  try {
    var owner = await login('owner');
    var partner = await login('partner');
    var member = await login('member');
    final subject = (await member.run('account'))['subject'];
    final company = await owner.run(
      "organization Customer ${owner.local['directory']}",
    );
    final org = company['organization'];
    await owner.enroll(company['membership']);
    final vendor = await partner.run(
      "organization Supplier ${partner.local['directory']}",
    );
    final supplier = vendor['organization'];
    await partner.enroll(vendor['membership']);
    final invitation = (await partner.run(
      'invite-member $supplier $subject',
    ))['id'];
    await deny(owner.run("join $invitation Wrong ${owner.local['directory']}"));
    check(
      (await member.run('joins') as List).single['id'] == invitation,
      'Addressed invitation',
    );
    final join = "join $invitation External ${member.local['directory']}";
    final identity = (await member.run(join))['membership'];
    await deny(member.run(join));
    await member.enroll(identity);
    check(
      (await partner.run('members $supplier') as List).length == 2,
      'Member roster',
    );
    await deny(member.run('project $org Unapproved'));
    final project = (await owner.run('project $org Example'))['id'];
    final env = (await owner.run('environment $project Production'))['id'];
    await deny(owner.run('invite $env $subject $supplier'));
    await owner.run('seed $project $env');
    await deny(owner.run('seed $project $env'), 409);
    await deny(partner.run('invite $env $subject $supplier'));
    final id = (await owner.run('invite $env $subject $supplier'))['id'];
    await deny(partner.run('accept $id'));
    await deny(member.run('review $id'));
    await member.run('accept $id');
    await deny(member.run('accept $id'), 409);
    final code = (await member.run('review $id'))['code'];
    await deny(partner.run('review $id'));
    final before = await member.admin.api('GET', 'access/$id') as Json;
    check(
      !before.containsKey('seed') && !before.containsKey('grant'),
      'No early release',
    );
    await deny(owner.run('approve $id $code'), 0);
    await deny(owner.run('verify $id incorrect'), 0);
    await owner.run('verify $id $code');
    await deny(owner.run('provision $id $code'), 0);
    await owner.run('approve $id $code');
    await deny(member.run('receive $id $code'), 0);
    final approvedRecord = await owner.admin.api('GET', 'access/$id') as Json;
    await deny(
      owner.admin.api('POST', 'access/$id/provision', {
        'signature': approvedRecord['approval'],
        'envelope': approvedRecord['seed']['envelope'],
      }),
    );
    final initial = (await owner.admin.api(
      'GET',
      'access/$id',
    ))['seed']['payload'];
    await owner.run('provision $id $code');
    await deny(owner.run('provision $id $code'), 409);
    stdout.writeln('restart');
    check(stdin.readLineSync() == 'ok', 'Restart');
    final directory = Directory(member.local['directory']);
    final alternate = await member.session.prove(
      identity,
      directory,
      'second',
      member.local['second'],
      rootPassword: member.local['root'],
    );
    await member.session.select(identity, alternate);
    await deny(member.admin.api('GET', 'access/$id'));
    final original = await member.session.prove(
      identity,
      directory,
      'laptop',
      member.local['unlock'],
    );
    await member.session.select(identity, original);
    final release = await member.admin.api('GET', 'access/$id');
    check(release['seed']['payload'] == initial, 'Ciphertext unchanged');
    check(
      (await member.run('receive $id $code'))['active'] == true,
      'Recipient acknowledgement',
    );
    check(
      (await owner.run('invitations') as List).single['state'] == 'active',
      'Active grant',
    );
    check(
      (await member.run('receive $id $code'))['active'] == true,
      'Repeat read after acknowledgment',
    );
    final configSet = await configurationTest(
      owner,
      partner,
      member,
      project,
      env,
      id,
      code,
      identity,
      config,
    );
    await changeTest(owner, partner, member, project, env, id, code, supplier);
    await deny(partner.run('access-reviews $env'));
    await owner.run('review-schedule $env user advisory 1 0 $id');
    await Future<void>.delayed(const Duration(milliseconds: 1100));
    await owner.run('review-sweep $env');
    final person = (await owner.run('access-reviews $env') as List).singleWhere(
      (r) =>
          r['category'] == 'user' &&
          r['status'] == 'due' &&
          (r['snapshot']['bindings'] as List).any((b) => b['id'] == id),
    );
    check(
      (person['snapshot']['bindings'] as List).any(
        (b) => b['kind'] == 'invite' && b['id'] == id && b['envelope'] != null,
      ),
      'Review preview covers the invitation',
    );
    final confirm =
        "recertify $env user ${person['target']} confirm ${person['stamp']} $id";
    await owner.run(confirm);
    await deny(owner.run(confirm), 409);
    await owner.run('review-schedule $env user mandatory 86400 60 $id');
    await member.admin.api('GET', 'access/$id');
    await rotationTest(owner, member, project, env, id, code, config);
    await agentRotationTest(owner, member, project, env, id, code, config);
    if (config['lease'] != null)
      await leasedDeployment(owner, project, env, config);
    // The full TPM, wave timeout and restore exercises span a token lifetime.
    // Log in again and prove the same enrolled devices before the long phase.
    if (config['lease']?['trust'] != null) {
      owner = await reactivate('owner', company['membership']);
      partner = await reactivate('partner', vendor['membership']);
      member = await reactivate('member', identity);
    }
    await pipelineTest(owner, member, project, env, id, code, config);
    await deny(partner.run('revoke-invite $id'), 409);
    await owner.run('review-schedule $env organization enforced 1 1 $id');
    await Future<void>.delayed(const Duration(milliseconds: 2100));
    await deny(member.admin.api('GET', 'access/$id'));
    // Wait for the background worker without calling the manual sweep.
    for (var attempt = 0; attempt < 20; attempt++) {
      final queue = await owner.run('access-reviews $env') as List;
      if (queue.any(
        (r) => r['target'] == supplier && r['status'] == 'suspended',
      ))
        break;
      await Future<void>.delayed(const Duration(milliseconds: 250));
    }
    check(
      (await owner.run('review-sweep $env'))['recorded'] == 0,
      'Sweep idempotence',
    );
    final companyReview = (await owner.run('access-reviews $env') as List)
        .singleWhere((r) => r['target'] == supplier);
    check(
      companyReview['status'] == 'suspended',
      'External organization suspended',
    );
    await deny(owner.run('invite $env $subject $supplier'), 409);
    final history = await owner.run('review-history $env') as List;
    check(
      history
                  .where(
                    (r) =>
                        r['action'] == 'automatic' && r['target'] == supplier,
                  )
                  .length ==
              1 &&
          history.any((r) => r['action'] == 'remind') &&
          history.any((r) => r['action'] == 'confirm'),
      'Immutable schedule, reminder and decision history',
    );
    await owner.run(
      "recertify $env organization $supplier reinstate ${companyReview['stamp']} $id",
    );
    stdout.writeln('check-retirements');
    check(stdin.readLineSync() == 'ok', 'Retired grants and envelopes');
    await deny(owner.run('revoke-invite $id'), 409);
    await deny(member.run('read-set $configSet $id $code'));
    await deny(member.admin.api('GET', 'access/$id'));
    final direct = User(member.session, config['identities']['personal']);
    final personal = await direct.run(
      "personal Personal ${direct.local['directory']}",
    );
    final next = (await owner.run('invite $env $subject direct'))['id'];
    await deny(member.run('accept $next'));
    await direct.enroll(personal['membership']);
    await direct.run('accept $next');
    await partner.run('suspend $supplier $identity');
    await direct.run('review $next');
    await owner.run('archive $project');
    await deny(direct.run('review $next'));
    stdout.writeln(
      'PASS  Signed access reviews, automatic suspension, irreversible grant retirement, organization and project administration, targeted invitations, independent verification, approval, key rewrap, encrypted references, typed schemas, CI submission and gates, independent audit witnessing, Agent quorum verification, replay rejection, offline catch-up and CI renewal, signed readiness, atomic updates, change policies, distinct approval votes, scoped grants, proposals, exports, deployment, encrypted reports, restart, revocation and archive',
    );
  } finally {
    for (final user in users) {
      user.session.close();
    }
  }
}
