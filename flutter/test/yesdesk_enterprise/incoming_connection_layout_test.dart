import 'package:flutter/material.dart';
import 'package:flutter_hbb/desktop/widgets/incoming_connection_layout.dart';
import 'package:flutter_hbb/yesdesk/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  for (final dpi in [1.0, 1.25, 1.5]) {
    testWidgets(
        'fits pending connection content at ${(dpi * 100).round()}% DPI',
        (tester) async {
      tester.view.devicePixelRatio = dpi;
      tester.view.physicalSize = Size(300 * dpi, 490 * dpi);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      var measured = 0.0;
      var allowed = false;
      var dismissed = false;
      await tester.pumpWidget(MaterialApp(
        theme: ThemeData.light(),
        darkTheme: ThemeData.dark(),
        themeMode: dpi == 1.25 ? ThemeMode.dark : ThemeMode.light,
        home: Scaffold(
          body: Column(
            children: [
              const SizedBox(height: 28),
              Expanded(
                child: IncomingConnectionLayout(
                  padding: const EdgeInsets.all(8),
                  onWindowHeight: (height) => measured = height,
                  children: [
                    const SizedBox(
                        height: 90,
                        child: Text('Богданов Илья Андреевич · i.bogdanov')),
                    const SizedBox(height: 105, child: Text('Permissions')),
                    YesDeskConsentActions(
                      allowLabel: 'Allow',
                      dismissLabel: 'Dismiss',
                      onAllow: () => allowed = true,
                      onDismiss: () => dismissed = true,
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ));
      expect(measured, inInclusiveRange(270, 320));
      tester.view.physicalSize = Size(300 * dpi, measured.ceil() * dpi);
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.text('Permissions').hitTestable(), findsOneWidget);
      await tester.tap(find.text('Allow').hitTestable());
      await tester.tap(find.text('Dismiss').hitTestable());
      expect(allowed && dismissed, isTrue);
    });
  }

  testWidgets('large content scrolls within the window height cap',
      (tester) async {
    var measured = 0.0;
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: SizedBox(
          height: 420,
          child: IncomingConnectionLayout(
            padding: const EdgeInsets.all(8),
            onWindowHeight: (height) => measured = height,
            children: const [SizedBox(height: 600), Text('Dismiss')],
          ),
        ),
      ),
    ));
    expect(measured, 420);
    await tester.drag(
        find.byType(SingleChildScrollView), const Offset(0, -350));
    await tester.pumpAndSettle();
    expect(find.text('Dismiss').hitTestable(), findsOneWidget);
  });
}
