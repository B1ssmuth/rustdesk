import 'dart:ffi';
import 'dart:io';
import 'package:device_info_plus/device_info_plus.dart';
import 'package:ffi/ffi.dart';
import 'package:flutter/material.dart';
import '../ssh/widgets/ssh_strings.dart';
import 'corporate_session.dart';
import 'workspace_ui.dart';

String _joinName() {
  final net = DynamicLibrary.open('netapi32.dll');
  final query = net.lookupFunction<
      Uint32 Function(Pointer<Utf16>, Pointer<Pointer<Utf16>>, Pointer<Int32>),
      int Function(Pointer<Utf16>, Pointer<Pointer<Utf16>>,
          Pointer<Int32>)>('NetGetJoinInformation');
  final release = net.lookupFunction<Uint32 Function(Pointer<Utf16>),
      int Function(Pointer<Utf16>)>('NetApiBufferFree');
  final name = calloc<Pointer<Utf16>>();
  final kind = calloc<Int32>();
  try {
    if (query(nullptr, name, kind) == 0 && name.value != nullptr) {
      return name.value.toDartString();
    }
    return '—';
  } finally {
    if (name.value != nullptr) release(name.value);
    calloc.free(name);
    calloc.free(kind);
  }
}

class DesktopSummary extends StatefulWidget {
  const DesktopSummary(
      {super.key,
      required this.language,
      required this.version,
      required this.copy});
  final String language;
  final Future<String> Function() version;
  final ValueChanged<String> copy;

  @override
  State<DesktopSummary> createState() => _DesktopSummaryState();
}

class _DesktopSummaryState extends State<DesktopSummary> {
  late final _data = _load();
  bool _busy = false;
  final _session = corporateSession;
  String? _owner;

  @override
  void initState() {
    super.initState();
    _owner = _session.profile?['username'];
    _session.addListener(_changed);
  }

  void _changed() {
    final owner = _session.profile?['username'] as String?;
    if (owner != _owner || !_session.canReadDirectory) recentComputers.clear();
    _owner = owner;
    setState(() {});
  }

  @override
  void dispose() {
    _session.removeListener(_changed);
    super.dispose();
  }

  Future<Map<String, String>> _load() async {
    final data = <String, String>{};
    try {
      data['host'] = Platform.localHostname;
    } catch (_) {}
    try {
      data['version'] = await widget.version();
    } catch (_) {}
    try {
      final nets = await NetworkInterface.list(type: InternetAddressType.IPv4);
      data['ip'] = nets
          .expand((n) => n.addresses)
          .map((a) => a.address)
          .toSet()
          .join(', ');
    } catch (_) {}
    if (Platform.isWindows) {
      try {
        data['join'] = _joinName();
      } catch (_) {}
      try {
        final os = await DeviceInfoPlugin().windowsInfo;
        final name = os.buildNumber >= 22000
            ? os.productName.replaceFirst('Windows 10', 'Windows 11')
            : os.productName;
        data['os'] = '$name ${os.displayVersion} (${os.buildNumber})';
      } catch (_) {
        data['os'] = Platform.operatingSystemVersion;
      }
    }
    return data;
  }

  @override
  Widget build(BuildContext context) {
    final t = SshStrings(widget.language).text;
    Widget block(String label, List<Widget> children) => ExpansionTile(
        key: PageStorageKey(label),
        tilePadding: EdgeInsets.zero,
        dense: true,
        initiallyExpanded: true,
        title: Text(label, style: Theme.of(context).textTheme.titleSmall),
        children: children);
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      FutureBuilder<Map<String, String>>(
          future: _data,
          builder: (_, state) {
            final data = state.data;
            return block(t('My computer', 'Мой компьютер'), [
              for (final entry in {
                'host': t('Computer name', 'Имя ПК'),
                'ip': 'IPv4',
                if (Platform.isWindows)
                  'join': t('Domain or workgroup', 'Домен или группа'),
                if (Platform.isWindows) 'os': 'Windows',
                'version': 'YES Desk',
              }.entries)
                Builder(builder: (_) {
                  final value = data?[entry.key] ?? '';
                  return Tooltip(
                      message:
                          '${entry.value} · ${value.isEmpty ? "—" : value}',
                      child: InkWell(
                          onTap:
                              value.isEmpty ? null : () => widget.copy(value),
                          child: Padding(
                              padding: const EdgeInsets.symmetric(vertical: 5),
                              child: Row(children: [
                                Expanded(
                                    flex: 2,
                                    child: Text(entry.value,
                                        style: Theme.of(context)
                                            .textTheme
                                            .bodySmall)),
                                Expanded(
                                    flex: 3,
                                    child: Text(value.isEmpty ? '—' : value,
                                        maxLines: 2,
                                        overflow: TextOverflow.ellipsis)),
                                const Icon(Icons.copy_outlined, size: 14),
                              ]))));
                })
            ]);
          }),
      if (_session.hasAdMfa)
        block(t('My permissions', 'Мои полномочия'), [
          for (final name in [
            if (_session.canReadDirectory) t('Workstations', 'Рабочие станции'),
            if (_session.canManageSoftware)
              t('Software deployment', 'Развёртывание ПО'),
            if (_session.canUseServers) t('Servers', 'Серверы'),
          ])
            Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Row(children: [
                  const Icon(Icons.check, size: 16),
                  const SizedBox(width: 8),
                  Expanded(child: Text(name)),
                ])),
        ]),
      if (_session.hasAdMfa && _session.canReadDirectory)
        ValueListenableBuilder<List<RecentComputer>>(
            valueListenable: recentComputers,
            builder: (_, items, __) =>
                block(t('Recent connections', 'Недавние подключения'), [
                  if (items.isEmpty)
                    Text(
                        t('No recent connections', 'Нет недавних подключений')),
                  for (final item in items)
                    ListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        title: Text(item.name, overflow: TextOverflow.ellipsis),
                        subtitle: item.online == null
                            ? null
                            : Text(item.online!
                                ? t('Agent reporting', 'Агент на связи')
                                : t('Offline', 'Не в сети')),
                        trailing: const Icon(Icons.arrow_forward, size: 16),
                        onTap: _busy
                            ? null
                            : () async {
                                if (!_session.canReadDirectory ||
                                    !_session.hasAdMfa) return;
                                setState(() => _busy = true);
                                try {
                                  await recentComputers.reconnect?.call(item);
                                } finally {
                                  if (mounted) setState(() => _busy = false);
                                }
                              }),
                  if (items.isNotEmpty)
                    TextButton(
                        onPressed: recentComputers.clear,
                        child: Text(t('Clear history', 'Очистить историю'))),
                ])),
    ]);
  }
}
