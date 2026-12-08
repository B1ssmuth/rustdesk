import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:xterm/xterm.dart';

import '../../models/model.dart';
import '../../models/terminal_model.dart';
import '../enterprise/windows_admin.dart';

class CorporateTerminal extends StatefulWidget {
  const CorporateTerminal({
    super.key,
    required this.ffi,
    required this.translate,
  });

  final FFI ffi;
  final String Function(String) translate;

  @override
  State<CorporateTerminal> createState() => _CorporateTerminalState();
}

class _CorporateTerminalState extends State<CorporateTerminal> {
  static int _nextId = 1;
  final _tabs = <({String shell, TerminalModel model})>[];
  int _selected = 0;
  bool _authenticating = false;

  String t(String key) => widget.translate(key);

  Future<void> _open(String shell) async {
    if (_authenticating ||
        _tabs.length >= 8 ||
        !widget.ffi.ffiModel.desktopSessionActive) return;
    setState(() => _authenticating = true);
    final credential = await showDialog<WindowsCredential>(
      context: context,
      builder: (_) => WindowsCredentialDialog(
        host: widget.ffi.id,
        login: '',
        showLogin: false,
        text: (en, ru) =>
            Localizations.localeOf(context).languageCode == 'ru' ? ru : en,
        explanation: t('yesdesk_terminal_windows_explanation'),
      ),
    );
    if (!mounted) return;
    setState(() => _authenticating = false);
    if (credential == null || !widget.ffi.ffiModel.desktopSessionActive) return;
    final model = TerminalModel(widget.ffi, _nextId++, true);
    widget.ffi.registerTerminalModel(model.terminalId, model);
    setState(() {
      _selected = _tabs.length;
      _tabs.add((shell: shell, model: model));
    });
    unawaited(model.openCorporateTerminal(
      shell == 'CMD' ? 'cmd' : 'powershell',
      credential.password,
    ));
  }

  void _disposeTerminal(TerminalModel model) {
    widget.ffi.unregisterTerminalModel(model.terminalId);
    unawaited(model.closeTerminal());
    model.dispose();
  }

  void _close(int index) {
    final tab = _tabs[index];
    _disposeTerminal(tab.model);
    setState(() {
      _tabs.removeAt(index);
      if (index < _selected || _selected >= _tabs.length) {
        _selected = (_selected - 1).clamp(0, _tabs.length).toInt();
      }
    });
  }

  @override
  void dispose() {
    for (final tab in _tabs) {
      _disposeTerminal(tab.model);
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final size = MediaQuery.sizeOf(context);
    return Dialog(
      insetPadding: const EdgeInsets.all(24),
      child: SizedBox(
        width: size.width * 0.88,
        height: size.height * 0.78,
        child: Column(
          children: [
            Wrap(
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 8,
              children: [
                Text(t('yesdesk_terminal_windows_title')),
                for (final shell in ['CMD', 'PowerShell'])
                  TextButton(
                    onPressed: _authenticating || _tabs.length >= 8
                        ? null
                        : () => _open(shell),
                    child: Text(shell),
                  ),
                IconButton(
                  onPressed: () => Navigator.pop(context),
                  tooltip: t('Close'),
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
            if (_tabs.isNotEmpty) ...[
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(children: [
                  for (var index = 0; index < _tabs.length; index++)
                    InputChip(
                      label: Text(
                          '${_tabs[index].shell} · ${_tabs[index].model.terminalId}'),
                      selected: index == _selected,
                      onSelected: (_) => setState(() => _selected = index),
                      onDeleted: () => _close(index),
                    ),
                ]),
              ),
              Expanded(
                child: IndexedStack(
                  index: _selected,
                  children: [
                    for (var index = 0; index < _tabs.length; index++)
                      _TerminalPane(
                        key: ValueKey(_tabs[index].model.terminalId),
                        model: _tabs[index].model,
                        active: index == _selected,
                      ),
                  ],
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _TerminalPane extends StatefulWidget {
  const _TerminalPane({super.key, required this.model, required this.active});

  final TerminalModel model;
  final bool active;

  @override
  State<_TerminalPane> createState() => _TerminalPaneState();
}

class _TerminalPaneState extends State<_TerminalPane> {
  final _focus = FocusNode();

  @override
  void didUpdateWidget(covariant _TerminalPane oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.active && !oldWidget.active) _focus.requestFocus();
  }

  @override
  void dispose() {
    _focus.dispose();
    super.dispose();
  }

  void _copy() {
    final model = widget.model;
    if (model.terminalController.selection case final selection?) {
      unawaited(Clipboard.setData(
        ClipboardData(text: model.terminal.buffer.getText(selection)),
      ));
    }
  }

  Future<void> _paste() async {
    if (!widget.model.terminalOpened) return;
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    if (mounted && widget.active && data?.text != null) {
      widget.model.terminal.paste(data!.text!);
    }
  }

  @override
  Widget build(BuildContext context) {
    final model = widget.model;
    return AnimatedBuilder(
      animation: model,
      builder: (_, __) => Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (model.terminalStatus case final String status)
            Padding(padding: const EdgeInsets.all(8), child: Text(status)),
          Expanded(
            child: CallbackShortcuts(
              bindings: {
                const SingleActivator(LogicalKeyboardKey.keyC,
                    control: true, shift: true): _copy,
                const SingleActivator(LogicalKeyboardKey.keyV,
                    control: true, shift: true): _paste,
              },
              child: TerminalView(
                model.terminal,
                controller: model.terminalController,
                focusNode: _focus,
                autofocus: widget.active,
                onSecondaryTapDown: (_, __) {
                  if (model.terminalController.selection != null) {
                    _copy();
                  } else {
                    unawaited(_paste());
                  }
                },
              ),
            ),
          ),
        ],
      ),
    );
  }
}
