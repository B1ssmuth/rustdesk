import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_admin.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_processes.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_power.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_services.dart';
import 'package:flutter_test/flutter_test.dart';

String _english(String en, String _) => en;

void main() {
  testWidgets('a disabled power policy explains why actions are unavailable',
      (tester) async {
    final admin = WindowsAdmin(
      'directory-row',
      (path, {query, String method = 'GET', body}) async {
        expect(method, 'GET');
        return {'status': 'ready', 'power': false};
      },
      deviceId: 'target',
      native: true,
    );
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(body: WindowsPower(admin: admin, text: _english)),
    ));
    await tester.pumpAndSettle();
    expect(find.text('Restart'), findsNothing);
    expect(find.text('Shut down'), findsNothing);
    expect(find.text('Power actions disabled by Management policy'),
        findsOneWidget);
  });

  testWidgets(
      'only visible sections load and successful results survive rebuilds and 429',
      (tester) async {
    final posts = <String>[];
    var busyQueue = false;
    final admin = WindowsAdmin('directory-row', (path,
        {query, String method = 'GET', body}) async {
      if (method == 'POST') {
        final operation = (body as Map)['operation'] as String;
        posts.add(operation);
        if (busyQueue) throw const CorporateApiError(429);
        return {'id': operation};
      }
      return {
        'state': 'completed',
        'result': {
          'rows': path.endsWith('process_list')
              ? [
                  {
                    'pid': 42,
                    'name': 'Fixture process',
                    'cpu': null,
                    'ram': null
                  },
                  {'pid': 0, 'name': 'Fixture idle', 'cpu': 99},
                ]
              : [
                  {
                    'name': 'FixtureSvc',
                    'display': 'Fixture service',
                    'description': 'Service description',
                    'status': 'Running',
                    'mode': 'Auto',
                  },
                ],
          if (path.endsWith('service_list')) 'allowed': ['fixturesvc'],
        },
      };
    }, deviceId: 'target', native: true);

    Widget card(int tick, {bool visible = true}) => MaterialApp(
          home: DefaultTabController(
            length: 3,
            child: Scaffold(
              appBar: AppBar(
                title: Text('Tick $tick'),
                bottom: const TabBar(tabs: [
                  Tab(text: 'Overview'),
                  Tab(text: 'Processes'),
                  Tab(text: 'Services'),
                ]),
              ),
              body: TabBarView(children: [
                const SizedBox(),
                WindowsReadTab(
                  key: const ValueKey(('target', 'processes')),
                  index: 1,
                  visible: visible,
                  builder: (active) => WindowsProcesses(
                      admin: admin, text: _english, active: active),
                ),
                WindowsReadTab(
                  key: const ValueKey(('target', 'services')),
                  index: 2,
                  visible: visible,
                  builder: (active) => WindowsServices(
                      admin: admin, text: _english, active: active),
                ),
              ]),
            ),
          ),
        );

    await tester.pumpWidget(card(0));
    await tester.pumpAndSettle();
    expect(posts, isEmpty);
    await tester.tap(find.text('Processes'));
    await tester.pumpAndSettle();
    expect(posts, ['process_list']);
    expect(find.text('Fixture process'), findsNothing);
    await tester.tap(find.text('Manageable'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('All processes').last);
    await tester.pumpAndSettle();
    expect(find.text('Fixture process'), findsOneWidget);
    expect(find.text('99'), findsNothing);
    expect(
      tester.getTopLeft(find.text('Fixture process')).dy,
      lessThan(tester.getTopLeft(find.text('Fixture idle')).dy),
    );
    expect(find.textContaining('Last updated'), findsOneWidget);

    await tester.pumpWidget(card(1));
    await tester.pumpAndSettle();
    expect(posts, ['process_list']);
    await tester.tap(find.text('Services'));
    await tester.pumpAndSettle();
    expect(posts, ['process_list', 'service_list']);
    expect(find.text('Fixture service'), findsOneWidget);
    expect(find.text('Service description'), findsOneWidget);
    expect(find.text('Automatic'), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.pump(const Duration(seconds: 31));
    expect(posts, ['process_list', 'service_list']);

    await tester.tap(find.text('Processes'));
    await tester.pumpAndSettle();
    expect(posts, ['process_list', 'service_list']);
    busyQueue = true;
    await tester.tap(find.byTooltip('Refresh'));
    await tester.pumpAndSettle();
    expect(find.text('Fixture process'), findsOneWidget);
    expect(find.textContaining('too many pending operations'), findsOneWidget);
    await tester.pump(const Duration(seconds: 31));
    expect(posts, ['process_list', 'service_list', 'process_list']);

    await tester.pumpWidget(card(2, visible: false));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 31));
    expect(posts, hasLength(3));
    await tester.pumpWidget(const SizedBox());
    await tester.pump(const Duration(seconds: 31));
    expect(posts, hasLength(3));
  });
}
