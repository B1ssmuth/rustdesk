import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_admin.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  String russian(String _, String text) => text;

  test('native operations submit typed jobs and use the persisted result',
      () async {
    final calls = <String>[];
    final admin = WindowsAdmin(
      'directory-row',
      (path, {query, String method = 'GET', body}) async {
        calls.add('$method $path');
        if (method == 'POST') {
          expect(body, {
            'operation': 'process_stop',
            'arguments': {'pid': 42, 'started': '20260101000000000000'},
            'confirmed': true,
          });
          return {'id': 'job'};
        }
        return {
          'state': 'completed',
          'result': {'stopped': true}
        };
      },
      deviceId: 'target',
      native: true,
    );
    expect(
        await admin.run('process_stop', 'unused', {
          'pid': 42,
          'started': '20260101000000000000',
        }),
        {'stopped': true, 'result_audited': true});
    expect(calls, [
      'POST /v2/devices/target/native-windows/jobs',
      'GET /v2/devices/target/native-windows/jobs/job',
    ]);
  });

  test('software removal keeps the result pending until refreshed inventory',
      () async {
    final admin = WindowsAdmin(
      'directory-row',
      (path, {query, String method = 'GET', body}) async {
        if (method == 'POST') {
          expect(body, {
            'operation': 'software_remove',
            'arguments': {
              'target': 'candidate',
              'candidate_job': 'inventory-job'
            },
            'confirmed': true,
          });
          return {'id': 'job'};
        }
        return {
          'state': 'scheduled',
          'result': {
            'exit_code': 3010,
            'removed': true,
            'reboot_required': true
          },
        };
      },
      deviceId: 'target',
      native: true,
    );
    final result = await admin.run('software_remove', '', {
      'target': 'candidate',
      'candidate_job': 'inventory-job',
    });
    expect(result['state'], 'scheduled');
    expect(result['exit_code'], 3010);
    expect(result['reboot_required'], isTrue);
  });

  test('a hidden read stops polling an already issued native job', () async {
    var visible = true;
    final methods = <String>[];
    final admin = WindowsAdmin(
      'directory-row',
      (path, {query, String method = 'GET', body}) async {
        methods.add(method);
        if (method == 'POST') return {'id': 'job'};
        visible = false;
        return {'state': 'running'};
      },
      deviceId: 'target',
      native: true,
    );
    await expectLater(
      admin.read('service_list', 'unused', () => visible),
      throwsA(isA<WindowsAdminFailure>()
          .having((failure) => failure.code, 'code', 'cancelled')),
    );
    expect(methods, ['POST', 'GET']);
  });

  test('missing agent never falls back to WinRM', () async {
    final admin = WindowsAdmin('directory-row', (_,
        {query, String method = 'GET', body}) {
      fail('A computer without a native agent must not dispatch.');
    }, native: true);
    expect(await admin.agentStatus(), {'status': 'uninstalled'});
    await expectLater(admin.run('process_list', 'unused'),
        throwsA(isA<WindowsAdminFailure>()));
  });

  test('WinRM failures are localized and raw diagnostics are discarded', () {
    expect(
        windowsAdminError(
            const WindowsAdminFailure('windows_identity'), russian),
        contains('другим SID'));
    expect(windowsAdminError(const CorporateApiError(503), russian),
        contains('полномочия в AD'));
    expect(windowsAdminError(const FormatException('#< CLIXML'), russian),
        'Не удалось выполнить операцию.');
    expect(windowsAdminError(const WindowsAdminFailure('cancelled'), russian),
        isNull);
  });
}
