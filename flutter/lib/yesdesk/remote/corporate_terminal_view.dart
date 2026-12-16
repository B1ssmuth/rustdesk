import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:xterm/xterm.dart';

import '../widgets.dart';

class CorporateTerminalView extends StatefulWidget {
  const CorporateTerminalView({
    super.key,
    required this.terminal,
    required this.controller,
    required this.ready,
    required this.active,
    required this.translate,
  });

  final Terminal terminal;
  final TerminalController controller;
  final bool ready;
  final bool active;
  final String Function(String) translate;

  @override
  State<CorporateTerminalView> createState() => _CorporateTerminalViewState();
}

class _CorporateTerminalViewState extends State<CorporateTerminalView> {
  final _focus = FocusNode();
  final _view = GlobalKey<TerminalViewState>();
  Offset? _selectionStart;
  int? _selectionPointer;

  @override
  void didUpdateWidget(covariant CorporateTerminalView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.active && !oldWidget.active) _focus.requestFocus();
  }

  @override
  void dispose() {
    _focus.dispose();
    super.dispose();
  }

  String? get _selectedText {
    final selection = widget.controller.selection;
    if (selection == null) return null;
    final selected = widget.terminal.buffer.getText(selection);
    return selected.isEmpty ? null : selected;
  }

  Future<void> _copy() async {
    final text = _selectedText;
    if (text == null) return;
    try {
      await Clipboard.setData(ClipboardData(text: text));
    } on PlatformException {
      _clipboardUnavailable();
    }
  }

  Future<void> _paste() async {
    if (!widget.ready) return;
    try {
      final data = await Clipboard.getData(Clipboard.kTextPlain);
      if (mounted && widget.active && widget.ready && data?.text != null) {
        widget.terminal.paste(data!.text!);
      }
    } on PlatformException {
      _clipboardUnavailable();
    }
  }

  void _clipboardUnavailable() {
    if (mounted) {
      ScaffoldMessenger.maybeOf(context)?.showSnackBar(SnackBar(
        content:
            Text(_label('Clipboard is unavailable', 'Буфер обмена недоступен')),
      ));
    }
  }

  String _label(String english, String russian) =>
      Localizations.localeOf(context).languageCode == 'ru' ? russian : english;

  KeyEventResult _key(FocusNode _, KeyEvent event) {
    final keyboard = HardwareKeyboard.instance;
    if (event is KeyUpEvent ||
        !keyboard.isControlPressed ||
        keyboard.isAltPressed ||
        keyboard.isMetaPressed) {
      return KeyEventResult.ignored;
    }
    if (event.logicalKey == LogicalKeyboardKey.keyC &&
        (keyboard.isShiftPressed || _selectedText != null)) {
      if (event is KeyDownEvent) unawaited(_copy());
      return KeyEventResult.handled;
    }
    if (event.logicalKey == LogicalKeyboardKey.keyV &&
        keyboard.isShiftPressed) {
      if (event is KeyDownEvent) unawaited(_paste());
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  Future<void> _clipboardMenu(Offset position) async {
    final action = await showYesDeskContextMenu(context, position, [
      PopupMenuItem(
        value: true,
        enabled: _selectedText != null,
        child: Text(widget.translate('Copy')),
      ),
      PopupMenuItem(
        value: false,
        enabled: widget.ready,
        child: Text(widget.translate('Paste')),
      ),
    ]);
    if (!mounted || !widget.active) return;
    _focus.requestFocus();
    if (action == true) {
      await _copy();
    } else if (action == false) {
      await _paste();
    }
  }

  void _startSelection(PointerDownEvent event) {
    if (event.kind != PointerDeviceKind.mouse ||
        event.buttons != kPrimaryMouseButton) return;
    _selectionPointer = event.pointer;
    _selectionStart = event.position;
    _focus.requestFocus();
  }

  void _moveSelection(PointerMoveEvent event) {
    final start = _selectionStart;
    final state = _view.currentState;
    if (event.pointer != _selectionPointer ||
        start == null ||
        state == null ||
        (event.position - start).distanceSquared < 9) return;
    final render = state.renderTerminal;
    render.selectCharacters(
      render.globalToLocal(start),
      render.globalToLocal(event.position),
    );
  }

  void _endSelection(PointerEvent event) {
    if (event.pointer != _selectionPointer) return;
    _selectionPointer = null;
    _selectionStart = null;
  }

  @override
  Widget build(BuildContext context) => Listener(
        onPointerDown: _startSelection,
        onPointerMove: _moveSelection,
        onPointerUp: _endSelection,
        onPointerCancel: _endSelection,
        child: TerminalView(
          widget.terminal,
          key: _view,
          controller: widget.controller,
          focusNode: _focus,
          autofocus: widget.active,
          shortcuts: const {},
          onKeyEvent: _key,
          onSecondaryTapUp: (details, _) =>
              unawaited(_clipboardMenu(details.globalPosition)),
        ),
      );
}
