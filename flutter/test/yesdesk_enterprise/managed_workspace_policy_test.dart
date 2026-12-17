import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/enterprise/managed_workspace.dart';
import 'package:flutter_hbb/yesdesk/theme.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('AD MFA launch is authorized by Management without ID fallback',
      (tester) async {
    tester.view.physicalSize = const Size(1250, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    const device = '63143ac0-5b13-45da-8ed3-e9a5efabeaec';
    const id = '54787641';
    final endpoint = List.filled(32, 'f2').join();
    final ordinary = <String>[];
    final launched = <(String, String, String, String)>[];
    var allow = false;
    var includeRdp = false;
    var includeConsoleUser = true;
    final session = CorporateSession(
      managementUrl: 'https://management.example.test',
      request: (_, __, ___, ____) async => {
        'token': 'access',
        'profile': {
          'username': 'operator',
          'role': 'admin',
          'ad_mfa': true,
          'managed_ad': true,
          'expires_at': DateTime.now().millisecondsSinceEpoch ~/ 1000 + 300,
        },
      },
    );
    await session.signIn('operator', 'domain password', '123456');
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [YesDeskColors.light]),
      home: Scaffold(
        body: ManagedWorkspace(
          language: 'en',
          query: '',
          tiles: false,
          favorites: false,
          session: session,
          onConnect: (id) async => ordinary.add(id),
          onUnattended: (id, device, key, windowsSession) async =>
              launched.add((id, device, key, windowsSession)),
          api: (path, {query, method = 'GET', body}) async {
            switch (path) {
              case '/v2/workspace/ad-tree':
                return {
                  'rows': [
                    {
                      'device_id': device,
                      'hostname': 'Pilot workstation',
                      'agent_registered': true,
                      'online': true,
                      'group_name': '',
                      'yesdesk_id': id,
                    },
                  ],
                  'hotels': [],
                };
              case '/v2/devices/$device/history':
                return [];
              case '/v2/devices/$device/connection':
                expect(method, 'POST');
                expect(query, {'mode': 'unattended'});
                if (!allow) throw const CorporateApiError(403);
                return {
                  'device_id': device,
                  'yesdesk_id': id,
                  'endpoint_key': endpoint,
                  'windows_sessions': [
                    if (includeConsoleUser)
                      {
                        'session_id': 3,
                        'logon_us': 1321038820000000,
                        'username': 'Local user',
                        'transport': 'console',
                        'state': 'active',
                      },
                    if (includeRdp)
                      {
                        'session_id': 1,
                        'logon_us': 1321038830000000,
                        'username': 'Remote user',
                        'transport': 'rdp',
                        'state': 'locked',
                      },
                  ],
                };
              default:
                throw StateError('Unexpected request');
            }
          },
        ),
      ),
    ));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Pilot workstation'));
    await tester.pumpAndSettle();
    final connect = find.widgetWithText(FilledButton, 'Connect');
    await tester.ensureVisible(connect);
    await tester.tap(connect);
    await tester.pumpAndSettle();
    expect(find.text('Unattended access to this computer was denied.'),
        findsOneWidget);
    expect(launched, isEmpty);
    expect(ordinary, isEmpty);

    allow = true;
    await tester.tap(connect);
    await tester.pumpAndSettle();
    expect(launched, [(id, device, endpoint, '3:1321038820000000:0')]);
    includeRdp = true;
    await tester.tap(connect);
    await tester.pumpAndSettle();
    expect(find.text('Console · Local user'), findsOneWidget);
    expect(find.text('RDP · Remote user'), findsOneWidget);
    expect(find.text('Locked'), findsOneWidget);
    expect(launched, hasLength(1));
    await tester.tap(find.text('RDP · Remote user'));
    await tester.pumpAndSettle();
    expect(launched.last, (id, device, endpoint, '1:1321038830000000:1'));
    includeConsoleUser = false;
    await tester.tap(connect);
    await tester.pumpAndSettle();
    expect(find.text('Console'), findsOneWidget);
    expect(find.text('Sign-in screen'), findsOneWidget);
    expect(find.text('RDP · Remote user'), findsOneWidget);
    await tester.tap(find.text('Console'));
    await tester.pumpAndSettle();
    expect(launched.last, (id, device, endpoint, 'console'));
    await tester.tap(find.text('Connect by ID'));
    await tester.pumpAndSettle();
    expect(ordinary, [id]);
    await tester.pumpWidget(const SizedBox.shrink());
    session.dispose();
  });

  for (final (language, brightness) in [
    ('en', Brightness.light),
    ('ru', Brightness.dark),
  ]) {
    testWidgets('maintenance is separate from the computer card in $language',
        (tester) async {
      tester.view.physicalSize = const Size(1250, 900);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final session = CorporateSession(
        managementUrl: 'https://management.example.test',
        request: (_, __, ___, ____) async => {
          'token': 'access',
          'profile': {
            'username': 'operator',
            'role': 'admin',
            'permissions': ['workstations', 'deployment'],
            'ad_mfa': true,
            'managed_ad': true,
            'expires_at': DateTime.now().millisecondsSinceEpoch ~/ 1000 + 300,
          },
        },
      );
      await session.signIn('operator', 'domain password', '123456');
      await tester.pumpWidget(MaterialApp(
        theme: ThemeData(brightness: brightness, extensions: [
          brightness == Brightness.dark
              ? YesDeskColors.dark
              : YesDeskColors.light,
        ]),
        home: Scaffold(
            body: ManagedWorkspace(
          language: language,
          query: '',
          tiles: false,
          favorites: false,
          session: session,
          onConnect: (_) async {},
          onUnattended: null,
          api: (path, {query, method = 'GET', body}) async {
            if (path == '/v2/workspace/ad-tree') {
              return {
                'rows': [
                  {
                    'device_id': 'device',
                    'ad_id': 'ad',
                    'hostname': 'Pilot workstation',
                    'agent_registered': true,
                    'online': true,
                    'group_name': '',
                    'workstation_policy_eligible': true,
                  }
                ],
                'hotels': []
              };
            }
            if (path.endsWith('/monitoring')) {
              return {
                'metrics': {'programs': []}
              };
            }
            if (path.endsWith('/history')) return [];
            if (method == 'POST') return {'id': 'job'};
            if (path.endsWith('/job')) {
              return {
                'state': 'completed',
                'result': {'rows': []}
              };
            }
            return <String, dynamic>{};
          },
        )),
      ));
      await tester.pumpAndSettle();
      final ru = language == 'ru';
      final maintenance = find.ancestor(
        of: find.text(
            ru ? 'Обслуживание рабочих станций' : 'Workstation maintenance'),
        matching: find.byWidgetPredicate((widget) => widget is TextButton),
      );
      expect(tester.widget<TextButton>(maintenance).onPressed, isNull);
      await tester.tap(find.text('Pilot workstation'));
      await tester.pumpAndSettle();
      expect(
          find.widgetWithText(Tab, ru ? 'Администрирование' : 'Administration'),
          findsNothing);
      expect(find.widgetWithText(Tab, ru ? 'Программы' : 'Programs'),
          findsOneWidget);
      final recipes = find.text(ru ? 'Рецепты удаления' : 'Uninstall recipes');
      expect(recipes, findsNothing);
      await tester.tap(maintenance);
      await tester.pumpAndSettle();
      expect(recipes, findsOneWidget);
      expect(find.byType(Dialog), findsOneWidget);
      await tester.pumpWidget(const SizedBox.shrink());
      session.dispose();
    });
  }

  for (final (registered, online, id, canConnect) in [
    (true, true, '54787641', true),
    (true, false, '54787641', true),
    (false, false, '54787641', true),
    (true, true, 'invalid ID', false),
    (true, false, null, false),
  ]) {
    testWidgets(
        'catalog connection with registered=$registered, online=$online and ID=$id',
        (tester) async {
      tester.view.physicalSize = const Size(1250, 900);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final calls = <String>[];
      final launched = <String>[];
      final userStatus = online
          ? 'Богданов Илья — Активен'
          : registered
              ? 'Не в сети. Последний пользователь: Богданов Илья'
              : 'Состояние неизвестно. Последний пользователь: Богданов Илья';
      await tester.pumpWidget(MaterialApp(
        theme: ThemeData(extensions: [YesDeskColors.light]),
        home: Scaffold(
          body: ManagedWorkspace(
            language: 'ru',
            query: 'Богданов Илья',
            tiles: false,
            favorites: false,
            onConnect: (id) async {
              launched.add(id);
            },
            api: (path, {query, method = 'GET', body}) async {
              calls.add('$method $path');
              return switch (path) {
                '/v2/workspace/ad-tree' => {
                    'rows': [
                      {
                        'device_id': 'catalog-device',
                        'hostname': 'YESSPB-006',
                        'hotel': '',
                        'agent_registered': registered,
                        'online': online,
                        'yesdesk_id': id,
                        'windows_user': 'Богданов Илья',
                        'windows_user_state': online
                            ? 'active'
                            : registered
                                ? 'offline'
                                : 'unknown',
                        'metadata': <String, dynamic>{},
                        'group_name': '',
                      },
                    ],
                    'hotels': [],
                  },
                '/v2/devices/catalog-device/history' => [],
                _ => throw StateError('Unexpected request'),
              };
            },
          ),
        ),
      ));
      await tester.pumpAndSettle();
      expect(find.textContaining(userStatus), findsOneWidget);
      await tester.tap(find.text('YESSPB-006'));
      await tester.pumpAndSettle();
      expect(find.text(userStatus), findsOneWidget);
      expect(find.text('Без отеля'), findsWidgets);
      expect(find.text('Привязать к отелю'), findsNothing);
      final connect = find.widgetWithText(FilledButton, 'Подключиться');
      await tester.ensureVisible(connect);
      expect(find.textContaining('Доступность транспорта неизвестна'),
          online ? findsNothing : findsOneWidget);
      if (canConnect) {
        await tester.tap(connect);
        await tester.pumpAndSettle();
        expect(launched, ['54787641']);
      } else {
        expect(tester.widget<FilledButton>(connect).onPressed, isNull);
        expect(find.text('Требуется корректный YES Desk ID.'), findsOneWidget);
        expect(launched, isEmpty);
      }
      expect(calls, [
        'GET /v2/workspace/ad-tree',
        'GET /v2/devices/catalog-device/history'
      ]);
    });
  }
}
