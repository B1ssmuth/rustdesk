import 'dart:convert';

import 'package:flutter/material.dart';

import '../ssh/controllers/ssh_tab.dart';
import '../ssh/models/ssh_profile.dart';
import '../ssh/services/ssh_transport.dart';
import '../ssh/storage/ssh_repository.dart';
import '../ssh/widgets/ssh_dialogs.dart';
import '../ssh/widgets/ssh_strings.dart';
import '../ssh/widgets/ssh_terminal_view.dart';
import 'windows_admin.dart';

class WindowsTerminal extends StatefulWidget {
  const WindowsTerminal({super.key, required this.admin, required this.labels});

  final WindowsAdmin admin;
  final SshStrings labels;

  @override
  State<WindowsTerminal> createState() => _WindowsTerminalState();
}

class _WindowsTerminalState extends State<WindowsTerminal>
    with AutomaticKeepAliveClientMixin {
  final _repository = SshRepository();
  final _tabs = <SshTab>[];
  SshTab? _selected;
  String? _error;
  bool _opening = false;

  SshStrings get l => widget.labels;
  @override
  bool get wantKeepAlive => true;

  @override
  void dispose() {
    for (final tab in _tabs) {
      tab.dispose();
    }
    super.dispose();
  }

  Future<void> _open(bool cmd) async {
    setState(() {
      _opening = true;
      _error = null;
    });
    try {
      final access = await widget.admin.terminalAccess(cmd);
      if (!mounted) return;
      final login = await sshTextDialog(
        context,
        l,
        l.text('Windows OpenSSH domain account',
            'Доменная учётная запись Windows OpenSSH'),
        initialValue: access.login,
      );
      if (!mounted || login == null) return;
      if (!RegExp(r'^S-1-[0-9]+(?:-[0-9]+)+$').hasMatch(access.sid)) {
        throw const WindowsAdminFailure('windows_identity');
      }
      final name = cmd ? 'CMD' : 'PowerShell';
      final tab = SshTab(
          SshProfile(
            id: 'terminal-${DateTime.now().microsecondsSinceEpoch}',
            name: name,
            host: access.host,
            username: login,
            auth: SshAuth.privateKey,
            scrollback: 1000,
          ),
          _repository);
      setState(() {
        _tabs.add(tab);
        _selected = tab;
      });
      final launch = cmd
          ? r'''& "$env:SystemRoot\System32\cmd.exe" /d /q /k 'chcp 65001 >nul' '''
          : r'''& "$PSHOME\powershell.exe" -NoLogo -NoProfile ''';
      final identityError = base64Encode(utf8.encode(l.text(
          'Windows authenticated a different account.',
          'Windows приняла учётную запись с другим SID.')));
      final script = '''
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne '${access.sid}') {
    [Console]::Error.WriteLine([Text.Encoding]::UTF8.GetString(
        [Convert]::FromBase64String('$identityError')))
    exit 1
}
[Console]::InputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new(\$false)
$launch
''';
      tab.connect(
          SshPrompts(
            verify: (key, ended) async =>
                mounted &&
                await sshConfirm(
                  context,
                  l,
                  l.text('Trust this Windows SSH server?',
                      'Доверять этому Windows SSH-серверу?'),
                  l.text('Trust and save', 'Доверять и сохранить'),
                  content: SelectableText(
                      '${tab.profile.endpoint}\n${key.algorithm} ${key.fingerprint}'),
                  ended: ended,
                ),
            password: (_) async => null,
            privateKey: (ended) async {
              if (!mounted) return null;
              final value = await sshDialog<SshCredential>(
                context,
                (_) => SshCredentialDialog(
                  labels: l,
                  destination: '$login@${tab.profile.endpoint}',
                  privateKey: true,
                  canPersist: false,
                ),
                ended: ended,
              );
              if (value?.keyPath == null || !mounted) return null;
              try {
                final current = await widget.admin.terminalAccess(cmd);
                if (current != access)
                  throw const WindowsAdminFailure('host_changed');
              } catch (error) {
                if (mounted)
                  setState(() => _error = windowsAdminError(error, l.text));
                return null;
              }
              return (
                path: value!.keyPath!,
                passphrase: value.secret.isEmpty ? null : value.secret
              );
            },
            challenge: (_, __) async => null,
          ),
          terminalCommand:
              'powershell.exe -NoLogo -NoProfile -OutputFormat Text -EncodedCommand '
              '${WindowsAdmin.encodePowerShell(script)}');
    } catch (error) {
      if (mounted) setState(() => _error = windowsAdminError(error, l.text));
    } finally {
      if (mounted) setState(() => _opening = false);
    }
  }

  void _close(SshTab tab) {
    setState(() {
      _tabs.remove(tab);
      if (_selected == tab) _selected = _tabs.lastOrNull;
    });
    tab.dispose();
  }

  @override
  Widget build(BuildContext context) {
    super.build(context);
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Wrap(
          spacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            for (final cmd in [false, true])
              TextButton.icon(
                onPressed: _opening ? null : () => _open(cmd),
                icon: const Icon(Icons.add),
                label: Text(cmd ? 'CMD' : 'PowerShell'),
              ),
          ]),
      if (_error case final String error) SelectableText(error, maxLines: 5),
      SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: Row(children: [
          for (final tab in _tabs)
            Padding(
              padding: const EdgeInsets.all(4),
              child: InputChip(
                selected: tab == _selected,
                onSelected: (_) => setState(() => _selected = tab),
                onDeleted: () => _close(tab),
                label: Text('${_tabs.indexOf(tab) + 1} · ${tab.title}'),
              ),
            ),
        ]),
      ),
      if (_selected case final SshTab tab)
        Expanded(
          child: ListenableBuilder(
            listenable: tab,
            builder: (context, _) => Column(children: [
              Text(
                  '${tab.profile.host} · ${tab.run?.failure?.name ?? tab.phase.name}'),
              Expanded(
                  child: SshTerminalView(
                      key: ObjectKey(tab), tab: tab, labels: l)),
            ]),
          ),
        ),
    ]);
  }
}
