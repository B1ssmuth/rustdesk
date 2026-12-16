import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_admin.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_diagnostics.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_processes.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_power.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_services.dart';
import 'package:flutter_hbb/yesdesk/enterprise/workstation_files.dart';
import 'package:flutter_test/flutter_test.dart';

String _english(String en, String _) => en;

void main() {
  testWidgets('file pane switches between local and remote sources',
      (tester) async {
    final admin = WindowsAdmin('fixture', (path,
        {query, String method = 'GET', body}) async {
      fail('Switching sources must not start a remote administrative job.');
    }, deviceId: 'target', native: true);
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: WorkstationFiles(admin: admin, text: _english, active: true),
      ),
    ));
    expect(find.text('Remote workstation'), findsOneWidget);
    expect(find.text('Operator computer'), findsNothing);
    await tester.tap(find.text('Two panes'));
    await tester.pumpAndSettle();
    expect(find.text('Choose local folder'), findsOneWidget);
    await tester.tap(find.text('Show second remote pane'));
    await tester.pumpAndSettle();
    expect(find.text('Operator computer'), findsNothing);
    expect(find.text('Remote workstation'), findsNWidgets(2));
    await tester.tap(find.text('Show operator computer'));
    await tester.pumpAndSettle();
    expect(find.text('Operator computer'), findsOneWidget);
  });

  testWidgets(
      'file pages retain existing entries and separate display from access',
      (tester) async {
    Map arguments = {};
    final admin = WindowsAdmin('fixture', (path,
        {query, String method = 'GET', body}) async {
      if (path.endsWith('native-windows')) {
        return {'status': 'ready', 'file_operator_browser': true};
      }
      if (method == 'POST') {
        arguments = body!['arguments'] as Map? ?? {};
        return {'id': 'page'};
      }
      return {
        'state': 'completed',
        'result': arguments['drive'] == null
            ? {
                'drives': ['C'],
              }
            : {
                'truncated': arguments['offset'] == null,
                if (arguments['offset'] == null) 'next_offset': 512,
                'entries': [
                  {
                    'name': arguments['offset'] == null ? 'Windows' : 'Temp',
                    'directory': true,
                    'browse': true,
                    'operable': arguments['offset'] != null,
                    'hidden': arguments['offset'] == null,
                  },
                ],
              },
      };
    }, deviceId: 'target', native: true);
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: WorkstationFiles(admin: admin, text: _english, active: true),
      ),
    ));
    await tester.tap(find.text('Local drives'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('C:\\'));
    await tester.pumpAndSettle();
    expect(find.text('Windows'), findsOneWidget);
    expect(find.text('Temp'), findsNothing);
    await tester.tap(find.text('Load more entries'));
    await tester.pumpAndSettle();
    expect(arguments, {'drive': 'C', 'components': [], 'offset': 512});
    expect(find.text('Windows'), findsOneWidget);
    expect(find.text('Temp'), findsOneWidget);
    expect(find.text('Load more entries'), findsNothing);
    await tester.tap(find.text('Temp'));
    await tester.pumpAndSettle();
    expect(arguments, {
      'drive': 'C',
      'components': ['Temp']
    });
  });

  testWidgets('file browsing uses typed relative paths and clears revoked data',
      (tester) async {
    final requests = <Map>[];
    var allowed = true;
    final admin = WindowsAdmin('fixture', (path,
        {query, String method = 'GET', body}) async {
      if (path.endsWith('native-windows')) {
        return {'status': 'ready', 'file_operator_browser': allowed};
      }
      if (method == 'POST') {
        requests.add(body!);
        return {'id': '${requests.length}'};
      }
      return {
        'state': 'completed',
        'result': requests.last['operation'] == 'file_change'
            ? {'changed': true}
            : path.endsWith('/1')
                ? {
                    'drives': ['C', 'D'],
                  }
                : {
                    'truncated': false,
                    'entries': [
                      {
                        'name': 'Инвентарь',
                        'directory': true,
                        'size': null,
                        'modified': '2026-12-01T10:00:00Z',
                      }
                    ],
                  }
      };
    }, deviceId: 'target', native: true);
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: WorkstationFiles(admin: admin, text: _english, active: true),
      ),
    ));
    await tester.tap(find.text('Local drives'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('C:\\'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Инвентарь'));
    await tester.pumpAndSettle();
    expect(requests, hasLength(3));
    expect(requests.last['operation'], 'file_list');
    expect(requests.last['arguments'], {
      'drive': 'C',
      'components': ['Инвентарь'],
    });
    await tester.tap(find.text('New folder'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextFormField), 'Папка');
    await tester.tap(find.text('Confirm'));
    await tester.pumpAndSettle();
    expect(requests[3], {
      'operation': 'file_change',
      'confirmed': true,
      'operator_paths': true,
      'arguments': {
        'drive': 'C',
        'components': ['Инвентарь'],
        'action': 'mkdir',
        'name': 'Папка',
      },
    });
    await tester.tap(find.byType(PopupMenuButton<String>));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Move'));
    await tester.pumpAndSettle();
    await tester.tap(find.byType(DropdownButtonFormField<String>));
    await tester.pumpAndSettle();
    await tester.tap(find.text('D:').last);
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextFormField).last, 'Архив');
    await tester.tap(find.text('Confirm'));
    await tester.pumpAndSettle();
    expect(requests[5], {
      'operation': 'file_change',
      'confirmed': true,
      'operator_paths': true,
      'arguments': {
        'drive': 'C',
        'components': ['Инвентарь'],
        'action': 'move',
        'name': 'Инвентарь',
        'recursive': true,
        'destination': 'Инвентарь',
        'destination_drive': 'D',
        'destination_components': ['Архив'],
      },
    });
    allowed = false;
    await tester.tap(find.byTooltip('Refresh'));
    await tester.pumpAndSettle();
    expect(requests, hasLength(7));
    expect(find.text('Инвентарь'), findsNothing);
    expect(find.textContaining('File browsing is unavailable'), findsOneWidget);
  });

  testWidgets(
      'RDP disconnect requires confirmation and dispatches the selected session',
      (tester) async {
    final posts = <Map>[];
    final admin = WindowsAdmin(
      'directory-row',
      (path, {query, String method = 'GET', body}) async {
        if (method == 'POST') {
          final job = body as Map;
          posts.add(job);
          return {'id': job['operation']};
        }
        if (path.endsWith('native-windows')) {
          return {'status': 'ready', 'extended': true};
        }
        return {
          'state': 'completed',
          'result': path.endsWith('diagnostics')
              ? {
                  'rows': [
                    {
                      'source': 'windows_session',
                      'target': 'session-generation',
                      'actions': ['session_disconnect'],
                      'values': {'session_id': 3, 'username': 'fixture'},
                    },
                  ],
                }
              : {'changed': true},
        };
      },
      deviceId: 'target',
      native: true,
    );
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
          body: WindowsDiagnostics(admin: admin, text: _english, active: true)),
    ));
    await tester.tap(find.text('Hardware'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Sessions').last);
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Get data'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Disconnect RDP'));
    await tester.pumpAndSettle();
    expect(posts, hasLength(1));
    expect(
        find.textContaining('Windows session will stay open'), findsOneWidget);
    await tester.tap(find.text('Confirm'));
    await tester.pumpAndSettle();
    expect(posts[1], {
      'operation': 'session_disconnect',
      'arguments': {'session': 3, 'target': 'session-generation'},
      'confirmed': true,
    });
    expect(find.text('Windows confirmed the change.'), findsOneWidget);
  });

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
    expect(find.text('Fixture process'), findsOneWidget);
    await tester.tap(find.text('All processes'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Manageable').last);
    await tester.pumpAndSettle();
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
