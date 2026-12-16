import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/yesdesk/remote/corporate_terminal_view.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xterm/xterm.dart';

void main() {
  testWidgets('terminal copies a mouse selection and keeps interrupt and paste',
      (tester) async {
    String? copied;
    final output = <String>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      switch (call.method) {
        case 'Clipboard.setData':
          copied = (call.arguments as Map)['text'] as String?;
        case 'Clipboard.getData':
          return {'text': 'pasted'};
      }
      return null;
    });
    final terminal = Terminal()..onOutput = output.add;
    final controller = TerminalController();
    addTearDown(() {
      messenger.setMockMethodCallHandler(SystemChannels.platform, null);
      controller.dispose();
    });
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: CorporateTerminalView(
            terminal: terminal,
            controller: controller,
            ready: true,
            active: true,
            translate: (text) => text),
      ),
    ));
    await tester.pumpAndSettle();
    terminal.write('copy this sample text');
    await tester.pump();
    final origin = tester.getTopLeft(find.byType(TerminalView));
    final gesture = await tester.startGesture(origin + const Offset(2, 8),
        kind: PointerDeviceKind.mouse);
    await gesture.moveTo(origin + const Offset(115, 8));
    await gesture.up();
    await tester.pump();
    expect(controller.selection, isNotNull);

    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyDownEvent(LogicalKeyboardKey.shiftLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyC);
    await tester.pump();
    expect(copied, startsWith('copy this'));
    expect(output, isEmpty);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyV);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.shiftLeft);
    await tester.pump();
    expect(output.join(), contains('pasted'));
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.tapAt(origin + const Offset(26, 8),
        kind: PointerDeviceKind.mouse, buttons: kSecondaryMouseButton);
    await tester.pumpAndSettle();
    expect(find.text('Copy'), findsOneWidget);
    expect(find.text('Paste'), findsOneWidget);
    copied = null;
    await tester.tap(find.text('Copy'));
    await tester.pumpAndSettle();
    expect(copied, startsWith('copy this'));
    controller.clearSelection();
    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyC);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    expect(output.last, '\x03');
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
