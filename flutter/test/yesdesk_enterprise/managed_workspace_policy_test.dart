import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/managed_workspace.dart';
import 'package:flutter_hbb/yesdesk/theme.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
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
      expect(find.textContaining('Богданов Илья'),
          online ? findsOneWidget : findsNothing);
      await tester.tap(find.text('YESSPB-006'));
      await tester.pumpAndSettle();
      expect(
          find.text('Богданов Илья'), online ? findsOneWidget : findsNothing);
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
