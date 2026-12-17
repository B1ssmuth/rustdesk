import 'dart:async';

import 'package:flutter/material.dart';

import '../../models/model.dart';
import '../../models/terminal_model.dart';
import '../enterprise/windows_admin.dart';
import 'corporate_terminal_view.dart';

class CorporateTerminal extends StatefulWidget {
  const CorporateTerminal({
    super.key,
    required this.ffi,
    required this.translate,
    this.beta = false,
  });

  final FFI ffi;
  final bool beta;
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

  @override
  void initState() {
    super.initState();
    if (!widget.beta) return;
    final model = TerminalModel(widget.ffi, _nextId++, true);
    widget.ffi.registerTerminalModel(model.terminalId, model);
    _tabs.add((shell: t('Terminal (beta)'), model: model));
    unawaited(model.openCorporateTerminal('beta', ''));
  }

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
                Text(t(widget.beta
                    ? 'Terminal (beta)'
                    : 'yesdesk_terminal_windows_title')),
                if (!widget.beta)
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
                        translate: t,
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

class _TerminalPane extends StatelessWidget {
  const _TerminalPane({
    super.key,
    required this.model,
    required this.active,
    required this.translate,
  });

  final TerminalModel model;
  final bool active;
  final String Function(String) translate;

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
        animation: model,
        builder: (_, __) => Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (model.terminalStatus case final String status)
              Padding(padding: const EdgeInsets.all(8), child: Text(status)),
            Expanded(
              child: CorporateTerminalView(
                terminal: model.terminal,
                controller: model.terminalController,
                ready: model.terminalOpened,
                active: active,
                translate: translate,
              ),
            ),
          ],
        ),
      );
}
