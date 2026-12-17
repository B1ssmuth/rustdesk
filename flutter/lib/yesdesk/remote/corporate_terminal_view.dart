import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:xterm/xterm.dart';

import '../terminal_selection.dart';
import '../widgets.dart';

class CorporateTerminalView extends StatefulWidget {
  const CorporateTerminalView({
    super.key,
    required this.terminal,
    required this.ready,
    required this.active,
    required this.translate,
  });

  final Terminal terminal;
  final bool ready;
  final bool active;
  final String Function(String) translate;

  @override
  State<CorporateTerminalView> createState() => _CorporateTerminalViewState();
}

class _CorporateTerminalViewState extends State<CorporateTerminalView> {
  final _focus = FocusNode();
  final _view = GlobalKey<TerminalViewState>();
  final _scroll = ScrollController();
  late final _selection = TerminalSelection(
    includeEndCell: true,
    cellAt: (position) {
      final render = _view.currentState!.renderTerminal;
      final local = render.globalToLocal(position);
      return render.getCellOffset(Offset(
        local.dx.clamp(0, render.size.width - 1).toDouble(),
        local.dy.clamp(0, render.size.height - 1).toDouble(),
      ));
    },
    anchor: (offset) => widget.terminal.buffer.createAnchorFromOffset(offset),
  );
  Offset? _selectionStart;
  Timer? _selectionScroll;
  bool _pasting = false;
  int? _selectionPointer;

  @override
  void initState() {
    super.initState();
    _scroll.addListener(_selection.extendDrag);
  }

  @override
  void didUpdateWidget(covariant CorporateTerminalView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.active && !oldWidget.active) _focus.requestFocus();
    if (!widget.active && oldWidget.active) _finishSelection();
  }

  @override
  void dispose() {
    _finishSelection();
    _scroll.dispose();
    _selection.dispose();
    _focus.dispose();
    super.dispose();
  }

  String? get _selectedText {
    final selection = _selection.selection;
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
    if (!widget.ready || _pasting) return;
    _pasting = true;
    try {
      final data = await Clipboard.getData(Clipboard.kTextPlain);
      final text = data?.text;
      if (mounted &&
          widget.active &&
          widget.ready &&
          text != null &&
          text.isNotEmpty) {
        widget.terminal.paste(text);
      }
    } on PlatformException {
      _clipboardUnavailable();
    } finally {
      _pasting = false;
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
    if (event.logicalKey == LogicalKeyboardKey.keyV) {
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
        enabled: widget.ready && !_pasting,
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
    _selection.beginDrag(event.position);
    _focus.requestFocus();
  }

  void _moveSelection(PointerMoveEvent event) {
    final start = _selectionStart;
    final state = _view.currentState;
    if (event.pointer != _selectionPointer ||
        start == null ||
        state == null ||
        (event.position - start).distanceSquared < 9) return;
    _selection.dragTo(event.position);
    _selectionScroll ??= Timer.periodic(const Duration(milliseconds: 32), (_) {
      if (!_scroll.hasClients || !_selection.dragging) return;
      final render = _view.currentState?.renderTerminal;
      final pointer = _selection.dragPosition;
      if (render == null || pointer == null) return;
      final y = render.globalToLocal(pointer).dy;
      final edge = (render.lineHeight / 2).clamp(0.0, render.size.height / 3);
      final direction = y < edge
          ? -1
          : y > render.size.height - edge
              ? 1
              : 0;
      if (direction == 0) return;
      final scroll = _scroll.position;
      final next = (scroll.pixels + direction * render.lineHeight)
          .clamp(scroll.minScrollExtent, scroll.maxScrollExtent)
          .toDouble();
      if (next != scroll.pixels) scroll.jumpTo(next);
    });
  }

  void _endSelection(PointerEvent event) {
    if (event.pointer == _selectionPointer) _finishSelection();
  }

  void _finishSelection() {
    _selectionPointer = null;
    _selectionStart = null;
    _selectionScroll?.cancel();
    _selectionScroll = null;
    _selection.endDrag();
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
          controller: _selection,
          scrollController: _scroll,
          focusNode: _focus,
          autofocus: widget.active,
          shortcuts: const {},
          onKeyEvent: _key,
          onSecondaryTapUp: (details, _) =>
              unawaited(_clipboardMenu(details.globalPosition)),
        ),
      );
}
