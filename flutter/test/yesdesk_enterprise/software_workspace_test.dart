import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/enterprise/software_workspace.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('confirmed deployment queues one typed job per selected device',
      (tester) async {
    final session = CorporateSession(managementUrl: 'https://test.invalid');
    addTearDown(session.dispose);
    final submissions = <String, Map>{};
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: SoftwareWorkspace(
          session: session,
          api: (path, {query, String method = 'GET', body}) async {
            if (path.endsWith('/packages')) {
              return {
                'rows': [
                  {
                    'id': 'fixture-msi',
                    'metadata': {
                      'name': 'Fixture',
                      'version': '24.0.37.92',
                      'architecture': 'x86',
                      'publisher': 'Test',
                    },
                    'size_bytes': 341344256,
                    'signature': 'verified',
                    'sha256': 'fixture-hash',
                  },
                ],
              };
            }
            if (path.endsWith('/devices')) {
              return {
                'rows': [
                  {'id': 'device-1', 'hostname': 'First workstation'},
                  {'id': 'device-2', 'hostname': 'Second workstation'},
                ],
              };
            }
            if (method == 'POST') {
              submissions[path] = body!;
              return {'id': 'test-job', 'state': 'queued'};
            }
            return {
              'state': 'completed',
              'result': {'exit_code': 0}
            };
          },
          text: (en, _) => en,
          close: () {},
        ),
      ),
    ));
    await tester.pumpAndSettle();
    await tester.tap(find.byType(DropdownButton<String>));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Fixture 24.0.37.92 · x86').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('First workstation').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Second workstation').last);
    await tester.pumpAndSettle();

    await tester.tap(find.text('Install'));
    await tester.pumpAndSettle();
    expect(submissions, isEmpty);
    await tester.tap(find.text('Confirm'));
    await tester.pump();
    expect(submissions.keys.toSet(), {
      '/v2/devices/device-1/native-windows/jobs',
      '/v2/devices/device-2/native-windows/jobs',
    });
    for (final body in submissions.values) {
      expect(body, {
        'operation': 'software_install',
        'arguments': {'package': 'fixture-msi'},
        'confirmed': true,
      });
    }
    await tester.pump(const Duration(seconds: 3));
    await tester.pumpAndSettle();
    expect(find.textContaining('Installation confirmed by inventory'),
        findsNWidgets(2));
  });
}
