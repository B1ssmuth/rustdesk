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
    addTearDown(() {
      messenger.setMockMethodCallHandler(SystemChannels.platform, null);
    });
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: CorporateTerminalView(
            terminal: terminal,
            ready: true,
            active: true,
            translate: (text) => text),
      ),
    ));
    await tester.pumpAndSettle();
    terminal.write('copy this sample text');
    await tester.pump();
    final controller =
        tester.widget<TerminalView>(find.byType(TerminalView)).controller!;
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
    expect(output, ['pasted']);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyV);
    await tester.pump();
    expect(output, ['pasted', 'pasted']);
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
  testWidgets(
      'scrollback keeps Cyrillic selection and extends beyond the viewport',
      (tester) async {
    String? copied;
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        copied = (call.arguments as Map)['text'] as String?;
      }
      return null;
    });
    addTearDown(() =>
        messenger.setMockMethodCallHandler(SystemChannels.platform, null));
    final terminal = Terminal();
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
          body: Center(
        child: SizedBox(
          width: 440,
          height: 190,
          child: CorporateTerminalView(
            terminal: terminal,
            ready: true,
            active: true,
            translate: (text) => text,
          ),
        ),
      )),
    ));
    await tester.pumpAndSettle();
    terminal.write(List.generate(50, (line) => 'Строка $line').join('\r\n'));
    await tester.pumpAndSettle();
    final finder = find.byType(TerminalView);
    final terminalView = tester.widget<TerminalView>(finder);
    final scroll = terminalView.scrollController!;
    final render = tester.state<TerminalViewState>(finder).renderTerminal;
    final top = tester.getTopLeft(finder);
    scroll.jumpTo(0);
    await tester.pump();
    final start = top + const Offset(2, 8);
    final drag =
        await tester.startGesture(start, kind: PointerDeviceKind.mouse);
    await drag.moveTo(top + Offset(100, render.lineHeight * 4 + 8));
    await drag.up();
    final before = terminal.buffer.getText(terminalView.controller!.selection);
    expect(before, startsWith('Строка 0\nСтрока 1'));
    await tester.sendEventToBinding(PointerScrollEvent(
      kind: PointerDeviceKind.mouse,
      position: top + const Offset(50, 50),
      scrollDelta: const Offset(0, 100),
    ));
    await tester.pumpAndSettle();
    expect(scroll.offset, greaterThan(0));
    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyC);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.pump();
    expect(copied, before);

    scroll.jumpTo(0);
    await tester.pump();
    final across =
        await tester.startGesture(start, kind: PointerDeviceKind.mouse);
    await across.moveTo(tester.getBottomLeft(finder) + const Offset(120, 10));
    for (var tick = 0; tick < 12; tick++) {
      await tester.pump(const Duration(milliseconds: 32));
    }
    await across.up();
    expect(scroll.offset, greaterThan(render.lineHeight * 6));
    final extended =
        terminal.buffer.getText(terminalView.controller!.selection);
    expect(extended, startsWith('Строка 0\nСтрока 1'));
    expect(extended, contains('Строка 15'));
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
