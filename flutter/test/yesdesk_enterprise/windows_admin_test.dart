import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/device_monitoring.dart';
import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_admin.dart';
import 'package:flutter_hbb/yesdesk/enterprise/maintenance_policy_dialog.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  String russian(String _, String text) => text;

  testWidgets('central service policy is submitted for the selected device',
      (tester) async {
    Map<String, dynamic>? submitted;
    final admin = WindowsAdmin(
      'directory-row',
      (path, {query, String method = 'GET', body}) async {
        if (method == 'POST') {
          expect(path, '/v2/windows-maintenance-policies');
          submitted = Map<String, dynamic>.from(body!);
          return {'id': 'policy'};
        }
        return {'rows': [], 'scopes': [], 'has_next': false};
      },
      deviceId: 'target-device',
      native: true,
    );
    await tester.pumpWidget(MaterialApp(
      home:
          Scaffold(body: MaintenancePolicyDialog(admin: admin, text: russian)),
    ));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Утвердить службу'));
    await tester.pumpAndSettle();
    await tester.tap(find.byType(DropdownButton<int>));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Текущее устройство').last);
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), 'ExampleService');
    await tester.tap(find.text('Запуск'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Утвердить'));
    await tester.pumpAndSettle();
    expect(submitted, {
      'kind': 'service',
      'target': 'ExampleService',
      'device_id': 'target-device',
      'operations': ['service_start'],
      'confirmed': true,
    });
  });

  testWidgets(
      'machine MSI gets a row action by ProductCode despite display differences',
      (tester) async {
    const code = '23170f69-40c1-2702-2301-000001000000';
    final admin = WindowsAdmin(
      'directory-row',
      (path, {query, String method = 'GET', body}) async {
        if (method == 'POST') {
          expect(body?['operation'], 'software_candidates');
          return {'id': 'options'};
        }
        return {
          'state': 'completed',
          'result': {
            'candidate_job': 'options',
            'rows': [
              {
                'kind': 'msi',
                'product_code': code,
                'target': 'stable-msi-target',
                'name': '7-Zip',
                'version': '23.01.00',
                'publisher': 'Igor Pavlov'
              }
            ]
          }
        };
      },
      deviceId: 'target',
      native: true,
    );
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: DeviceMonitoring(
          load: () async => {
            'metrics': {
              'programs': [
                {
                  'name': '7-Zip 23.01 (x64 edition)',
                  'version': '23.01.00.0',
                  'publisher': 'Igor Pavlov',
                  'product_code': '{${code.toUpperCase()}}',
                }
              ]
            }
          },
          text: russian,
          programs: true,
          canRemoveSoftware: true,
          softwareAdmin: admin,
        ),
      ),
    ));
    await tester.pumpAndSettle();
    expect(find.text('Проверить возможность удаления'), findsNothing);
    expect(find.text('Обновить список программ'), findsOneWidget);
    expect(find.byTooltip('Удалить'), findsOneWidget);
    await tester.tap(find.byTooltip('Удалить'));
    await tester.pumpAndSettle();
    expect(find.text('Удалить программу'), findsOneWidget);
    await tester.tap(find.text('Отмена'));
    await tester.pumpAndSettle();
  });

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
