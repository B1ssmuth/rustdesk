import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/device_monitoring.dart';
import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_admin.dart';
import 'package:flutter_hbb/yesdesk/enterprise/maintenance_policy_dialog.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  String russian(String _, String text) => text;

  testWidgets('AppX groups matching packages but keeps individual owners',
      (tester) async {
    const package = 'Test.App_1.2.3.4_x64__8wekyb3d8bbwe';
    final rows = [
      for (final (sid, user) in [
        ('S-1-5-21-666-222-333-1001', 'WORKSTATION/qqq'),
        ('S-1-5-21-111-222-333-1002', 'CORP/operator'),
      ])
        {
          'package_name': package,
          'name': 'Test.App',
          'display_name': 'Test App',
          'version': '1.2.3.4',
          'installer_type': 'appx',
          'user_sid': sid,
          'owner_name': user,
        },
      {
        'name': 'System.Test',
        'installer_type': 'appx',
        'system_app': true,
        'version': '1.0',
      },
    ];
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
          body: DeviceMonitoring(
        programs: true,
        text: russian,
        load: () async => {
          'metrics': {'additional_programs': rows}
        },
      )),
    ));
    await tester.pumpAndSettle();
    expect(find.text('Test App'), findsOneWidget);
    expect(find.text('Владельцев: 2'), findsOneWidget);
    expect(find.text('System.Test'), findsNothing);
    await tester.tap(find.text('Test App'));
    await tester.pumpAndSettle();
    expect(find.text('WORKSTATION/qqq'), findsOneWidget);
    expect(find.text('CORP/operator'), findsOneWidget);
  });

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
    Map? removal;
    var statusChecks = 0;
    final admin = WindowsAdmin(
      'directory-row',
      (path, {query, String method = 'GET', body}) async {
        if (method == 'POST') {
          if (body?['operation'] == 'software_remove') {
            removal = body;
            return {'id': 'uninstall'};
          }
          expect(body?['operation'], 'software_candidates');
          return {'id': 'options'};
        }
        if (path.endsWith('/uninstall')) {
          if (statusChecks++ == 0) {
            return {
              'state': 'scheduled',
              'result': {'removed': true}
            };
          }
          return {
            'state': 'completed',
            'result': {'removed': true, 'inventory_confirmed': true}
          };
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
                'maintenance': true,
                'personal_execution': false,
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
              'software_received_at': statusChecks > 1 ? 'new' : 'old',
              'programs': [
                if (statusChecks <= 1)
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
    expect(find.textContaining('утверждённый рецепт'), findsNothing);
    expect(find.byType(TextField), findsOneWidget,
        reason: 'Only the background search field is present.');
    await tester.tap(find.widgetWithText(FilledButton, 'Удалить'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 350));
    expect(find.text('Ожидается обновлённая инвентаризация'), findsOneWidget);
    await tester.pump(const Duration(seconds: 3));
    await tester.pumpAndSettle();
    expect(find.text('Удаление подтверждено инвентаризацией'), findsOneWidget);
    expect(find.text('7-Zip 23.01 (x64 edition)'), findsNothing);
    expect(removal?['maintenance'], true);
    expect(removal?['confirmed'], true);
    expect(removal?['arguments'],
        {'candidate_job': 'options', 'target': 'stable-msi-target'});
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
