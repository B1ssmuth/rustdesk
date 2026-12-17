import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../date_time.dart';
import 'corporate_audit_labels.dart';
import 'csv_cell.dart';
import 'windows_admin.dart';

class DeviceAudit extends StatefulWidget {
  const DeviceAudit({super.key, required this.load, required this.text});

  final Future<dynamic> Function(Map<String, String>) load;
  final String Function(String, String) text;

  @override
  State<DeviceAudit> createState() => _DeviceAuditState();
}

class _DeviceAuditState extends State<DeviceAudit> {
  late Future<dynamic> _entries = widget.load(_query());
  static const _pageSize = 50;
  int _offset = 0;
  bool _technical = false;
  bool _exporting = false;
  String _operator = '';
  String _category = '';
  String _result = '';
  DateTimeRange? _period;

  String t(String en, String ru) => widget.text(en, ru);

  Map<String, String> _query({int? offset, int limit = _pageSize + 1}) => {
        'offset': (offset ?? _offset).toString(),
        'limit': limit.toString(),
        'technical': _technical.toString(),
        if (_operator.isNotEmpty) 'operator': _operator,
        if (_category.isNotEmpty) 'category': _category,
        if (_result.isNotEmpty) 'result': _result,
        if (_period case final DateTimeRange range) ...{
          'since': range.start.toUtc().toIso8601String(),
          'until': DateTime(range.end.year, range.end.month, range.end.day + 1)
              .toUtc()
              .toIso8601String(),
        },
      };

  void _reload([int offset = 0]) {
    setState(() {
      _offset = offset;
      _entries = widget.load(_query());
    });
  }

  Future<void> _export() async {
    if (_exporting) return;
    final query = _query(offset: 0, limit: 100);
    query.putIfAbsent('until', () => DateTime.now().toUtc().toIso8601String());
    setState(() => _exporting = true);
    try {
      final destination = await FilePicker.platform.saveFile(
        fileName: 'yesdesk-audit.csv',
        type: FileType.custom,
        allowedExtensions: ['csv'],
      );
      if (destination == null || !mounted) return;
      final lines = <String>[
        [
          t('Operator', 'Оператор'),
          t('Time', 'Время'),
          t('Action', 'Действие'),
          t('Target', 'Цель'),
          t('Result', 'Результат')
        ].map(csvCell).join(','),
      ];
      for (var offset = 0; mounted; offset += 100) {
        final page =
            await widget.load({...query, 'offset': offset.toString()}) as List;
        for (final entry in page.cast<Map>()) {
          lines.add([
            entry['actor_display_name'] ?? entry['actor'],
            entry['recorded_at'],
            entry['action'],
            entry['target'],
            entry['outcome']
          ].map(csvCell).join(','));
        }
        if (page.length < 100) break;
      }
      if (mounted)
        await File(destination)
            .writeAsString('\uFEFF${lines.join('\r\n')}\r\n');
    } catch (_) {
      if (mounted)
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(
            content: Text(t(
                'Audit export failed.', 'Не удалось экспортировать журнал.'))));
    } finally {
      if (mounted) setState(() => _exporting = false);
    }
  }

  Widget _filter(String value, Map<String, String> items,
          ValueChanged<String> change) =>
      DropdownButton<String>(
        value: value,
        items: [
          for (final item in items.entries)
            DropdownMenuItem(value: item.key, child: Text(item.value))
        ],
        onChanged: (value) {
          if (value == null) return;
          change(value);
          _reload();
        },
      );

  @override
  Widget build(BuildContext context) => Column(children: [
        Wrap(
            spacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              SizedBox(
                  width: 175,
                  child: TextField(
                    maxLength: 128,
                    decoration: InputDecoration(
                        labelText: t('Operator', 'Оператор'), counterText: ''),
                    onSubmitted: (value) {
                      _operator = value.trim();
                      _reload();
                    },
                  )),
              _filter(
                  _category,
                  {
                    '': t('All categories', 'Все категории'),
                    'connection': t('Connections', 'Подключения'),
                    'files': t('Files', 'Файлы'),
                    'terminal': t('Terminal', 'Терминал'),
                    'software': t('Programs', 'Программы'),
                    'processes': t('Processes', 'Процессы'),
                    'services': t('Services', 'Службы'),
                    'sessions': t('Sessions', 'Сеансы'),
                    'power': t('Power', 'Питание'),
                    'policy': t('Policies', 'Политики'),
                    'other': t('Other', 'Прочее'),
                  },
                  (value) => _category = value),
              _filter(
                  _result,
                  {
                    '': t('All results', 'Все результаты'),
                    'authorized': t('Authorized', 'Разрешено'),
                    'started': t('Started', 'Начато'),
                    'completed': t('Completed', 'Завершено'),
                    'failed': t('Error', 'Ошибка'),
                    'denied': t('Denied', 'Отказано'),
                    'unconfirmed': t('Unconfirmed', 'Не подтверждено'),
                  },
                  (value) => _result = value),
              TextButton(
                onPressed: () async {
                  final now = DateTime.now();
                  final period = await showDateRangePicker(
                    context: context,
                    firstDate: DateTime(2020),
                    lastDate: now,
                    initialDateRange: _period,
                  );
                  if (mounted && period != null) {
                    _period = period;
                    _reload();
                  }
                },
                child: Text(_period == null
                    ? t('Period', 'Период')
                    : "${MaterialLocalizations.of(context).formatShortDate(_period!.start)} – ${MaterialLocalizations.of(context).formatShortDate(_period!.end)}"),
              ),
              if (_period != null)
                IconButton(
                    icon: const Icon(Icons.clear),
                    tooltip: t('Clear period', 'Сбросить период'),
                    onPressed: () {
                      _period = null;
                      _reload();
                    }),
              FilterChip(
                label: Text(t('Technical events', 'Технические события')),
                selected: _technical,
                onSelected: (value) {
                  _technical = value;
                  _reload();
                },
              ),
              IconButton(
                  icon: const Icon(Icons.refresh),
                  tooltip: t('Refresh', 'Обновить'),
                  onPressed: () => _reload(_offset)),
              TextButton(
                  onPressed: _exporting ? null : _export,
                  child: Text(t('Export CSV', 'Экспорт CSV'))),
            ]),
        if (_exporting) const LinearProgressIndicator(),
        Expanded(
            child: FutureBuilder<dynamic>(
          future: _entries,
          builder: (_, state) {
            if (state.connectionState == ConnectionState.waiting)
              return const Center(child: CircularProgressIndicator());
            if (state.hasError)
              return Center(
                  child: Text(t('Action log unavailable.',
                      'Журнал действий недоступен.')));
            final entries = state.data as List? ?? [];
            return Column(children: [
              if (entries.isEmpty)
                Text(t('No matching actions.',
                    'Нет действий по выбранным фильтрам.')),
              Expanded(
                  child: ListView.builder(
                itemCount:
                    entries.length > _pageSize ? _pageSize : entries.length,
                itemBuilder: (_, index) {
                  final entry = entries[index] as Map;
                  final outcome = entry['outcome']?.toString() ?? '';
                  final details = RegExp(
                          r'(?:^|:)(code|win32|exit|session|pid|service)=([^:]+)')
                      .allMatches(outcome);
                  return ExpansionTile(
                    title: Text(
                        corporateAuditLabel(entry, t, includeDetails: false)),
                    subtitle: Text([
                      entry['actor_display_name'] ?? entry['actor'],
                      formatYesDeskTime(entry['recorded_at'], seconds: true),
                      for (final detail in details)
                        if (detail[1] == 'code')
                          windowsAdminError(WindowsAdminFailure(detail[2]!), t)
                        else if (detail[1] == 'win32')
                          'Win32 ${detail[2]}'
                        else if (detail[1] == 'session')
                          "${t('Session', 'Сеанс')} ${detail[2]}"
                        else if (detail[1] == 'pid')
                          "PID ${detail[2]}"
                        else if (detail[1] == 'service')
                          detail[2]
                        else
                          "${t('Exit code', 'Код завершения')} ${detail[2]}",
                    ].whereType<String>().join(' · ')),
                    children: [
                      ListTile(
                        title: Text(
                            t('Technical details', 'Технические подробности')),
                        subtitle: SelectableText(
                            "${entry['action']}\n${entry['target']}\n$outcome"),
                      )
                    ],
                  );
                },
              )),
              Wrap(children: [
                TextButton(
                    onPressed: _offset == 0
                        ? null
                        : () => _reload(_offset - _pageSize),
                    child: Text(t('Previous', 'Назад'))),
                TextButton(
                    onPressed: entries.length <= _pageSize
                        ? null
                        : () => _reload(_offset + _pageSize),
                    child: Text(t('Next', 'Далее'))),
              ]),
            ]);
          },
        )),
      ]);
}
