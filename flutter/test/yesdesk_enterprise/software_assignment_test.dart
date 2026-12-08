import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/software_assignment.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets(
      'requires preview of the exact group before creating an assignment',
      (tester) async {
    await tester.binding.setSurfaceSize(const Size(1100, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final paths = <String>[];
    Map<String, dynamic>? recorded;
    var exact = false;
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: SoftwareAssignment(
          text: (en, _) => en,
          api: (path, {query, method = 'GET', body}) async {
            paths.add(path);
            expect(method, 'POST');
            if (path.endsWith('/jobs')) recorded = body;
            return {
              'fingerprint': 'confirmed-evidence',
              'gpo_name': 'Pilot policy',
              'gpo': 'policy-id',
              'unc': r'\\files.example.test\packages\fixture.msi',
              'exact': exact,
              'group_count': exact ? 1 : 2,
              'targets': [
                {
                  'ad_id': 'computer-id',
                  'hostname': 'PC-Pilot',
                  'host': 'pilot.example.test',
                  'ou_path': ['Workstations'],
                  'hotel': 'Pilot Hotel',
                  'registered': false
                },
              ],
            };
          },
          package: const {
            'id': 'package-id',
            'msi_name': 'Fixture',
            'version': '2.4.0',
            'architecture': 'x64'
          },
          scopes: const [
            {'id': 'pilot', 'label': 'Pilot', 'pilot': true}
          ],
          computer: 'computer-id',
          action: 'install',
        ),
      ),
    ));
    final confirm = find.widgetWithText(FilledButton, 'Confirm deployment');
    expect(tester.widget<FilledButton>(confirm).onPressed, isNull);
    await tester.tap(find.text('Preview'));
    await tester.pumpAndSettle();
    expect(find.textContaining('pilot.example.test'), findsOneWidget);
    expect(tester.widget<FilledButton>(confirm).onPressed, isNull);

    exact = true;
    await tester.tap(find.text('Preview'));
    await tester.pumpAndSettle();
    await tester.tap(confirm);
    await tester.pumpAndSettle();
    expect(paths,
        ['/v2/software/preview', '/v2/software/preview', '/v2/software/jobs']);
    expect(recorded, containsPair('fingerprint', 'confirmed-evidence'));
    expect(recorded, containsPair('computers', ['computer-id']));
  });
}
