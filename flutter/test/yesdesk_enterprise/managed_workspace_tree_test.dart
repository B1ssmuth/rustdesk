import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/enterprise/managed_workspace.dart';
import 'package:flutter_hbb/yesdesk/theme.dart';
import 'package:flutter_test/flutter_test.dart';

Widget workspace(WorkspaceApi api) => MaterialApp(
      theme: ThemeData(extensions: [YesDeskColors.light]),
      home: Scaffold(
        body: ManagedWorkspace(
          language: 'en',
          query: '',
          tiles: false,
          favorites: false,
          onConnect: (_) async {},
          api: api,
        ),
      ),
    );

Finder foldersNamed(String name) => find.byWidgetPredicate(
      (widget) =>
          widget is ListTile &&
          widget.title is Text &&
          (widget.title as Text).data == name &&
          widget.leading is Icon &&
          [Icons.expand_more, Icons.chevron_right]
              .contains((widget.leading as Icon).icon),
    );

void main() {
  testWidgets('same-name OUs remain distinct and repeated IDs cannot nest',
      (tester) async {
    tester.view.physicalSize = const Size(1100, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);

    Map<String, String> node(String id, String label) =>
        {'id': id, 'label': label};
    final botanica = node('hotel:1', 'Botanica');
    final east = node('ou:2', 'Support');
    final west = node('ou:3', 'Support');
    final nested = node('ou:4', 'Reception');

    Map<String, dynamic> computer(
            String name, List<Map<String, String>> path) =>
        {'hostname': name, 'ad_id': name, 'hotel': 'Botanica', 'ad_tree': path};

    await tester
        .pumpWidget(workspace((path, {query, method = 'GET', body}) async {
      expect(path, '/v2/workspace/ad-tree');
      return {
        'hotels': ['Botanica', 'Botanica', 'Botanica'],
        'rows': [
          computer('EAST-01', [botanica, east, nested, east]),
          computer('EAST-02', [botanica, east, nested]),
          computer('WEST-01', [botanica, west]),
        ],
      };
    }));
    await tester.pumpAndSettle();
    expect(foldersNamed('Botanica'), findsOneWidget);
    expect(foldersNamed('Support'), findsNWidgets(2));
    final reception = foldersNamed('Reception');
    expect(reception, findsOneWidget);
    expect(find.text('EAST-01'), findsOneWidget);
    expect(find.text('EAST-02'), findsOneWidget);
    await tester.tap(reception);
    await tester.pumpAndSettle();
    expect(find.text('EAST-01'), findsNothing);
    expect(find.text('EAST-02'), findsNothing);
    expect(find.text('WEST-01'), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('loads pages lazily and keeps scroll and folders on refresh',
      (tester) async {
    tester.view.physicalSize = const Size(1100, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final offsets = <int>[];
    Map<String, dynamic> computer(int number) => {
          'hostname': 'PC-$number',
          'ad_id': 'object-$number',
          'hotel': 'Botanica',
          'ou_path': ['Botanica', number == 0 ? 'Training' : 'IT'],
        };

    await tester
        .pumpWidget(workspace((path, {query, method = 'GET', body}) async {
      final offset = int.parse(query!['offset']!);
      offsets.add(offset);
      return {
        'rows': List.generate(
            100, (index) => computer(offset == 100 ? 99 + index : index)),
        'has_next': offset == 0,
      };
    }));
    await tester.pumpAndSettle();
    expect(offsets, [0]);
    expect(find.text('Next'), findsNothing);
    await tester.tap(foldersNamed('Training'));
    await tester.pumpAndSettle();
    expect(find.text('PC-0'), findsNothing);

    final list = find.byKey(const PageStorageKey('managed-catalog'));
    final controller = tester.widget<ListView>(list).controller!;
    controller.jumpTo(controller.position.maxScrollExtent - 16);
    await tester.pumpAndSettle();
    expect(offsets, [0, 100]);
    final directory = tester.widget<ListView>(list);
    // Two hundred results include one overlap. The collapsed folder hides PC-0.
    expect(
        (directory.childrenDelegate as SliverChildBuilderDelegate).childCount,
        201);
    final position = controller.offset;
    await tester.tap(find.byTooltip('Refresh'));
    await tester.pumpAndSettle();
    expect(offsets, [0, 100, 0, 100]);
    expect(controller.offset, closeTo(position, 1));
    controller.jumpTo(0);
    await tester.pumpAndSettle();
    expect(find.text('PC-0'), findsNothing);
    expect(foldersNamed('Training'), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('older servers still show nested departments', (tester) async {
    final requests = <String>[];
    await tester
        .pumpWidget(workspace((path, {query, method = 'GET', body}) async {
      requests.add(path);
      if (path == '/v2/workspace/ad-tree') throw const CorporateApiError(404);
      return {
        'hotels': ['Botanica', 'Botanica'],
        'rows': [
          {
            'hostname': 'RECEPTION-01',
            'hotel': 'Botanica',
            'ou_path': ['Hotels', 'Botanica', 'Support', 'Reception'],
          },
        ],
      };
    }));
    await tester.pumpAndSettle();
    expect(requests, ['/v2/workspace/ad-tree', '/v2/workspace']);
    expect(foldersNamed('Botanica'), findsOneWidget);
    expect(foldersNamed('Support'), findsOneWidget);
    expect(foldersNamed('Reception'), findsOneWidget);
    expect(foldersNamed('Hotels'), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
