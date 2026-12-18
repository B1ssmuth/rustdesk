import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/enterprise/managed_workspace.dart';
import 'package:flutter_hbb/yesdesk/theme.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  for (final manager in [false, true]) {
    testWidgets(
        'RDS opens sessions without desktop or software actions, manager=$manager',
        (tester) async {
      tester.view.physicalSize = const Size(1366, 768);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final session = CorporateSession(
          managementUrl: 'https://demo.invalid',
          request: (_, __, ___, ____) async => {
                'token': 'access',
                'profile': {
                  'username': 'operator',
                  'managed_ad': true,
                  'ad_mfa': true,
                  'permissions': [if (manager) 'servers' else 'workstations'],
                  'expires_at':
                      DateTime.now().millisecondsSinceEpoch ~/ 1000 + 300
                }
              });
      await session.signIn('operator', 'fixture', '000000');
      await tester.pumpWidget(MaterialApp(
          theme: ThemeData(extensions: [YesDeskColors.light]),
          home: Scaffold(
              body: ManagedWorkspace(
                  language: 'en',
                  query: '',
                  tiles: false,
                  favorites: false,
                  session: session,
                  onConnect: (_) async => fail('No desktop launch'),
                  api: (path, {query, method = 'GET', body}) async {
                    if (path == '/v2/workspace/ad-tree') {
                      expect(query?['rds_only'], manager ? 'true' : null);
                      return {
                        'rows': [
                          {
                            'hostname': 'RDS01',
                            'device_id': 'device',
                            'ad_id': 'ad',
                            'dns_name': 'rds01.mcm.ru',
                            'device_class': 'rds',
                            'agent_registered': true,
                            'online': true,
                            'rds_verified': true,
                            'group_name': '',
                            'active_session_count': 50,
                            'disconnected_count': 0,
                            'locked_count': 0
                          }
                        ],
                        'hotels': []
                      };
                    }
                    if (path.endsWith('/sessions')) {
                      return {
                        'session_snapshot': 'complete',
                        'rows': List.generate(
                            50,
                            (i) => {
                                  'session_id': i + 1,
                                  'username': 'LAB\\user$i',
                                  'state': 'active',
                                  'transport': 'rdp',
                                  'session_target': 'target$i',
                                  'fresh': true
                                })
                      };
                    }
                    if (path.endsWith('/history')) return [];
                    return {};
                  }))));
      await tester.pumpAndSettle();
      expect(find.text('Manage RDS'), manager ? findsOneWidget : findsNothing);
      await tester.tap(find.text('RDS01'));
      await tester.pumpAndSettle();
      expect(find.text('Sessions'), findsOneWidget);
      expect(find.textContaining('LAB\\user49'), findsOneWidget);
      expect(find.text('Connect'), findsNothing);
      expect(find.text('Programs'), manager ? findsOneWidget : findsNothing);
      await tester.tap(find.byType(PopupMenuButton<String>).hitTestable().last);
      await tester.pumpAndSettle();
      expect(find.text('View'), findsOneWidget);
      expect(find.text('Control'), findsOneWidget);
      expect(find.text('Disconnect'), manager ? findsOneWidget : findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
      session.dispose();
    });
  }
}
