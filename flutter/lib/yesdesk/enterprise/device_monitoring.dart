import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../date_time.dart';
import 'management_table.dart';

class DeviceMonitoring extends StatefulWidget {
  const DeviceMonitoring({
    super.key,
    required this.load,
    required this.text,
    this.programs = false,
  });

  final Future<dynamic> Function() load;
  final String Function(String, String) text;
  final bool programs;

  @override
  State<DeviceMonitoring> createState() => _DeviceMonitoringState();
}

class _DeviceMonitoringState extends State<DeviceMonitoring> {
  late Future<dynamic> _snapshot = widget.load();
  String _search = '';
  String _sort = 'name';
  bool _ascending = true;

  String t(String en, String ru) => widget.text(en, ru);
  String _value(Object? value) => value?.toString() ?? '—';

  String _size(Object? bytes) =>
      bytes is num ? '${(bytes / (1 << 30)).toStringAsFixed(1)} GiB' : '—';

  Widget _detail(String label, Object? value) => ListTile(
        dense: true,
        title: Text(label),
        subtitle: SelectableText(_value(value)),
      );

  Widget _usage(String title, String detail, double? value) => ListTile(
        dense: true,
        title: Text(title),
        subtitle: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(detail),
            if (value != null)
              LinearProgressIndicator(
                value: value.clamp(0, 1).toDouble(),
                semanticsLabel: title,
              ),
          ],
        ),
      );

  double? _fraction(Object? used, Object? total) =>
      used is num && total is num && total > 0 ? used / total : null;

  Widget _metrics(Map snapshot, Map metrics) {
    final metadata = snapshot['metadata'] as Map? ?? {};
    final cpu = metrics['cpu_percent'];
    final uptime = metrics['uptime_seconds'];
    return ListView(children: [
      _detail('CPU', metadata['cpu']),
      _usage(t('CPU usage', 'Загрузка CPU'), cpu == null ? '—' : '$cpu%',
          _fraction(cpu, 100)),
      _usage(
          t('RAM used / total', 'RAM занято / всего'),
          '${_size(metrics['ram_used_bytes'])} / ${_size(metadata['ram_bytes'])}',
          _fraction(metrics['ram_used_bytes'], metadata['ram_bytes'])),
      _detail(t('Windows version', 'Версия Windows'), metadata['os']),
      _detail(t('Manufacturer', 'Производитель'), metrics['manufacturer']),
      _detail(t('Model', 'Модель'), metadata['model']),
      _detail(t('Serial number', 'Серийный номер'), metrics['serial_number']),
      _detail(t('Graphics adapters', 'Видеокарты'),
          (metrics['gpus'] as List?)?.join(', ')),
      _detail('IP', (metadata['addresses'] as List?)?.join(', ')),
      _detail('MAC', (metrics['mac_addresses'] as List?)?.join(', ')),
      for (final nic
          in (metrics['network_interfaces'] as List? ?? []).whereType<Map>())
        _detail(
            nic['name'].toString(),
            [
              if (nic['up'] == true)
                t('Connected', 'Подключён')
              else
                t('Down', 'Отключён'),
              if (nic['mac'] != null) nic['mac'],
              ...(nic['addresses'] as List? ?? []),
            ].join(' · ')),
      _detail(
          t('YES Desk client', 'Клиент YES Desk'), metrics['client_version']),
      _detail(t('YES Desk agent', 'Агент YES Desk'), metadata['agent_version']),
      _detail(
          t('Uptime at sampling', 'Время работы на момент замера'),
          uptime is int
              ? Duration(seconds: uptime).toString().split('.').first
              : null),
      _detail(t('Last boot', 'Последняя загрузка'),
          formatYesDeskTime(metrics['booted_at'], seconds: true)),
      _detail(t('Last heartbeat', 'Последняя связь'),
          formatYesDeskTime(snapshot['last_heartbeat'], seconds: true)),
      for (final disk in (metrics['disks'] as List? ?? []).whereType<Map>())
        _disk(disk),
    ]);
  }

  Widget _disk(Map disk) {
    final total = disk['bytes'];
    final free = disk['free_bytes'];
    final used = total is num && free is num ? total - free : null;
    return _usage(
        disk['name'].toString(),
        t('Used / free / total', 'Занято / свободно / всего') +
            ' · ' +
            [_size(used), _size(free), _size(total)].join(' / '),
        _fraction(used, total));
  }

  Map<String, String> get _columns => {
        'name': t('Name', 'Название'),
        'version': t('Version', 'Версия'),
        'publisher': t('Publisher', 'Издатель'),
        'installed_on': t('Installation date', 'Дата установки'),
        'registry_view':
            t('Registry view (bit)', 'Разрядность по ветке реестра'),
      };

  Future<void> _export(List<Map> rows) async {
    String cell(Object? value) {
      final text = value?.toString() ?? '';
      final safe =
          RegExp(r'^\s*[=+\-@]|^[\t\r\n]').hasMatch(text) ? "'$text" : text;
      return '"${safe.replaceAll('"', '""')}"';
    }

    try {
      final path = await FilePicker.platform.saveFile(
        fileName: 'yesdesk-programs.csv',
        type: FileType.custom,
        allowedExtensions: ['csv'],
      );
      if (path == null) return;
      final lines = [
        _columns.values.map(cell).join(','),
        for (final row in rows)
          _columns.keys.map((key) => cell(row[key])).join(','),
      ];
      await File(path)
          .writeAsString('\uFEFF${lines.join('\r\n')}\r\n', flush: true);
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(
          content: Text(t('Could not export programs.',
              'Не удалось экспортировать программы.'))));
    }
  }

  Widget _programs(Map metrics) {
    final programs = metrics['programs'] as List?;
    if (programs == null) {
      return Center(
          child: Text(
              t('No software inventory.', 'Нет данных об установленном ПО.')));
    }
    final rows = programs.whereType<Map>().where((entry) {
      return entry.values.any((value) =>
          value?.toString().toLowerCase().contains(_search) ?? false);
    }).toList()
      ..sort((a, b) {
        final comparison = _value(a[_sort])
            .toLowerCase()
            .compareTo(_value(b[_sort]).toLowerCase());
        return _ascending ? comparison : -comparison;
      });
    return Column(children: [
      Text(t('Programs registered for all users in Windows',
          'Программы, зарегистрированные в Windows для всех пользователей')),
      if (metrics['programs_truncated'] == true)
        Text(t('The agent returned a partial inventory.',
            'Агент передал неполный список программ.')),
      TextField(
        decoration:
            InputDecoration(labelText: t('Search programs', 'Поиск программ')),
        onChanged: (value) =>
            setState(() => _search = value.trim().toLowerCase()),
      ),
      Wrap(crossAxisAlignment: WrapCrossAlignment.center, children: [
        DropdownButton<String>(
          value: _sort,
          items: [
            for (final column in _columns.entries)
              DropdownMenuItem(value: column.key, child: Text(column.value)),
          ],
          onChanged: (value) {
            if (value != null) setState(() => _sort = value);
          },
        ),
        IconButton(
          tooltip: t('Reverse sort order', 'Обратить порядок сортировки'),
          icon: Icon(_ascending ? Icons.arrow_upward : Icons.arrow_downward),
          onPressed: () => setState(() => _ascending = !_ascending),
        ),
        TextButton(
          onPressed: rows.isEmpty ? null : () => _export(rows),
          child: Text(t('Export CSV', 'Экспорт CSV')),
        ),
      ]),
      Expanded(
        child: ManagementTable(
          headings: _columns.values.toList(),
          rowCount: rows.length,
          cells: (index) =>
              [for (final key in _columns.keys) _value(rows[index][key])],
        ),
      ),
    ]);
  }

  @override
  Widget build(BuildContext context) => FutureBuilder<dynamic>(
        future: _snapshot,
        builder: (_, state) {
          final snapshot = state.data as Map?;
          final metrics = snapshot?['metrics'] as Map?;
          return Column(children: [
            ListTile(
              dense: true,
              title: Text(state.hasError
                  ? t('Could not load data', 'Не удалось загрузить данные')
                  : metrics == null
                      ? t('No agent measurements', 'Нет замеров агента')
                      : snapshot?['fresh'] == true
                          ? t('Agent measurements', 'Замеры агента')
                          : t('Last known data', 'Последние известные данные')),
              subtitle: metrics == null
                  ? null
                  : Text(formatYesDeskTime(
                      widget.programs
                          ? metrics['software_received_at']
                          : snapshot?['received_at'],
                      seconds: true)),
              trailing: IconButton(
                tooltip: t('Refresh', 'Обновить'),
                icon: const Icon(Icons.refresh),
                onPressed: () => setState(() => _snapshot = widget.load()),
              ),
            ),
            if (state.connectionState == ConnectionState.waiting)
              const LinearProgressIndicator(),
            if (snapshot != null)
              Expanded(
                  child: widget.programs
                      ? _programs(metrics ?? {})
                      : _metrics(snapshot, metrics ?? {})),
          ]);
        },
      );
}
