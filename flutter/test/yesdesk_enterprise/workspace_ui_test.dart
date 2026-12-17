import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/desktop_summary.dart';
import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/enterprise/software_workspace.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_hbb/yesdesk/enterprise/workspace_ui.dart';
import 'package:flutter_hbb/yesdesk/enterprise/device_monitoring.dart';
import 'package:flutter_hbb/yesdesk/enterprise/managed_workspace.dart';
import 'package:flutter_hbb/yesdesk/enterprise/program_table.dart';
import 'package:flutter_hbb/yesdesk/theme.dart';

void main() {
  test('recent devices are unique, limited to five and clearable', () {
    final recent = RecentComputers();
    for (final n in [1, 2, 3, 4, 5, 6, 3]) {
      recent.remember((device: '$n', id: 'desk$n', name: 'PC$n', online: null));
    }
    expect(recent.value.map((e) => e.device), ['3', '6', '5', '4', '2']);
    recent.refresh({
      'test': {'device_id': '3', 'agent_registered': true, 'online': true}
    });
    expect(recent.value.first.online, true);
    recent.clear();
    expect(recent.value, isEmpty);
    recent.dispose();
  });

  testWidgets('personal sidebar hides corporate blocks and copies values',
      (tester) async {
    String? copied;
    await tester.pumpWidget(MaterialApp(
        home: Scaffold(
            body: SingleChildScrollView(
                child: DesktopSummary(
                    language: 'ru',
                    version: () async => '4.5.8',
                    copy: (value) => copied = value)))));
    await tester.runAsync(() async {
      await Future<void>.delayed(const Duration(milliseconds: 100));
    });
    await tester.pumpAndSettle();
    expect(find.text('Мои полномочия'), findsNothing);
    expect(find.text('Недавние подключения'), findsNothing);
    await tester.tap(find.text('4.5.8'));
    expect(copied, '4.5.8');
    await tester.tap(find.text('Мой компьютер'));
    await tester.pumpAndSettle();
    expect(find.text('4.5.8'), findsNothing);
  });

  final sample = {
    'metrics': {
      'programs': [
        for (int i = 0; i < 35; i++)
          {
            'name': 'Example $i',
            'version': '4.5.8',
            'publisher': 'Long company name ' * 8,
            'installer_type': 'exe'
          }
      ]
    }
  };
  testWidgets('column choice persists and details keep hidden fields',
      (tester) async {
    final prefs = <String, String>{};
    WorkspaceUi.read = (key) => prefs[key] ?? '';
    WorkspaceUi.write = (key, value) => prefs[key] = value;
    addTearDown(() {
      WorkspaceUi.read = (_) => '';
      WorkspaceUi.write = (_, __) {};
    });
    Widget view() => MaterialApp(
        home: Scaffold(
            body: DeviceMonitoring(
                programs: true,
                text: (en, _) => en,
                load: () async => sample)));
    await tester.pumpWidget(view());
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Columns'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(CheckboxListTile, 'Publisher'));
    await tester.tap(find.text('Apply'));
    await tester.pumpAndSettle();
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpWidget(view());
    await tester.pumpAndSettle();
    final grid = tester.widget<ProgramTable>(find.byType(ProgramTable));
    expect(grid.headings, isNot(contains('Publisher')));
    await tester.tap(find.text('Example 0'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsOneWidget);
    expect(find.byType(SelectableText), findsWidgets);
  });

  testWidgets('deployment-only access keeps filters when maximizing',
      (tester) async {
    final session = CorporateSession(
        managementUrl: 'https://test.invalid',
        request: (_, __, ___, ____) async => {
              'token': 'test',
              'profile': {
                'username': 'pilot',
                'managed_ad': true,
                'ad_mfa': true,
                'permissions': ['deployment'],
                'expires_at':
                    DateTime.now().millisecondsSinceEpoch ~/ 1000 + 300
              }
            });

    await session.signIn('pilot', 'test', '123456');
    await tester.pumpWidget(MaterialApp(
        home: Scaffold(
            body: SoftwareWorkspace(
                session: session,
                text: (en, _) => en,
                api: (path, {query, method = 'GET', body}) async {
                  if (path.endsWith('/devices')) {
                    return {
                      'rows': [
                        {'id': 'pc', 'hostname': 'Pilot PC'}
                      ]
                    };
                  }
                  if (path.endsWith('/monitoring')) return sample;
                  if (method == 'POST') return {'id': 'job'};
                  if (path.endsWith('/job')) {
                    return {
                      'state': 'completed',
                      'result': {'rows': []}
                    };
                  }
                  return {'rows': []};
                }))));
    await tester.pumpAndSettle();
    expect(find.text('Uninstall recipes'), findsOneWidget);
    await tester.tap(find.text('Installed software'));
    await tester.pumpAndSettle();
    await tester.enterText(
        find
            .descendant(
                of: find.byType(Dialog), matching: find.byType(TextField))
            .last,
        'Example 20');
    for (final icon in [Icons.fullscreen, Icons.fullscreen_exit]) {
      await tester.tap(find.byIcon(icon));
      await tester.pumpAndSettle();
      expect(find.text('Example 20'), findsWidgets);
      expect(find.text('Example 0'), findsNothing);
    }
    await tester.pumpWidget(const SizedBox.shrink());
    session.dispose();
  });

  for (final size in [
    const Size(1366, 768),
    const Size(1920, 1080),
    const Size(2560, 1440)
  ]) {
    testWidgets('program grid $size at Windows display scales', (tester) async {
      tester.view.physicalSize = size;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      for (final ratio in [1.0, 1.25, 1.5]) {
        tester.view.devicePixelRatio = ratio;
        for (final ru in [true, false]) {
          await tester.pumpWidget(MaterialApp(
              theme: ThemeData(
                  brightness: ru ? Brightness.dark : Brightness.light),
              home: Scaffold(
                  body: Center(
                      child: SizedBox(
                width: (size.width / ratio - 340) * .53,
                height: size.height / ratio - 180,
                child: DeviceMonitoring(
                    programs: true,
                    text: (en, r) => ru ? r : en,
                    load: () async => sample),
              )))));
          await tester.pumpAndSettle();
          expect(tester.takeException(), isNull);
          expect(find.byType(ProgramTable), findsOneWidget);
          expect(find.text('Example 0'), findsOneWidget);
          expect(find.text(ru ? 'Дата установки' : 'Installation date'),
              findsOneWidget);
          expect(find.text(ru ? 'Каталог' : 'Catalog'), findsNothing);
        }
      }
    });
  }

  testWidgets('pinned cells stay in place and the final column is reachable',
      (tester) async {
    await tester.pumpWidget(MaterialApp(
        home: Scaffold(
            body: SizedBox(
                width: 430,
                child: ProgramTable(
                  headings: const [
                    'Name',
                    'Version',
                    'Publisher',
                    'Date',
                    'Size'
                  ],
                  rowCount: 1,
                  action: (_) => const Icon(Icons.delete),
                  onOpen: null,
                  cells: (_) => const ['Alpha', '1', 'Corp', '2026', '30 MiB'],
                )))));
    await tester.pumpAndSettle();
    final a = tester.getCenter(find.text('Alpha'));
    final icon = tester.getCenter(find.byIcon(Icons.delete));
    final bar = tester
        .widgetList<Scrollbar>(find.byType(Scrollbar))
        .firstWhere((b) => b.thumbVisibility == true);
    final controller = bar.controller!;
    expect(controller.position.maxScrollExtent, greaterThan(0));
    controller.jumpTo(controller.position.maxScrollExtent);
    await tester.pumpAndSettle();
    expect(tester.getCenter(find.text('Alpha')), a);
    expect(tester.getCenter(find.byIcon(Icons.delete)), icon);
    expect(tester.getCenter(find.text('30 MiB')).dx, lessThan(430));
  });

  testWidgets('card dragging and fullscreen retain the programs filter',
      (tester) async {
    tester.view.physicalSize = const Size(1600, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final saved = <String, String>{};
    WorkspaceUi.write = (k, v) => saved[k] = v;
    WorkspaceUi.read = (k) => saved[k] ?? '';
    addTearDown(() {
      WorkspaceUi.write = (_, __) {};
      WorkspaceUi.read = (_) => '';
    });
    await tester.pumpWidget(MaterialApp(
        theme: ThemeData(extensions: [YesDeskColors.light]),
        home: Scaffold(
            body: ManagedWorkspace(
                language: 'en',
                query: '',
                tiles: false,
                favorites: false,
                onConnect: (_) async {},
                api: (path, {query, method = 'GET', body}) async {
                  if (path.endsWith('/monitoring')) return sample;
                  if (path.endsWith('/history')) return [];
                  return {
                    'rows': [
                      {
                        'device_id': 'id',
                        'hostname': 'Pilot PC',
                        'group_name': '',
                        'online': true,
                        'agent_registered': true
                      }
                    ],
                    'hotels': []
                  };
                }))));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Pilot PC'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(Tab, 'Programs'));
    await tester.pumpAndSettle();
    await tester.enterText(
        find
            .descendant(
                of: find.byType(DeviceMonitoring),
                matching: find.byType(TextField))
            .last,
        'Example 21');
    await tester.pumpAndSettle();
    await tester.drag(find.byKey(const ValueKey('computer-card-divider')),
        const Offset(-110, 0));
    await tester.pumpAndSettle();
    expect(double.parse(saved['yesdesk-card-width']!), greaterThan(848));
    for (final icon in [Icons.fullscreen, Icons.fullscreen_exit]) {
      await tester.tap(find.byIcon(icon));
      await tester.pumpAndSettle();
      expect(find.text('Example 21'), findsWidgets);
      expect(find.text('Example 0'), findsNothing);
    }
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
