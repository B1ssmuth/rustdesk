import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../date_time.dart';
import 'windows_admin.dart';
import 'management_table.dart';

class WindowsEvents extends StatefulWidget {
  const WindowsEvents({
    super.key,
    required this.admin,
    required this.text,
    required this.canReadSecurity,
    this.active = true,
  });

  final WindowsAdmin admin;
  final bool active;
  final bool canReadSecurity;
  final String Function(String, String) text;

  @override
  State<WindowsEvents> createState() => _WindowsEventsState();
}

class _WindowsEventsState extends State<WindowsEvents> {
  final _source = TextEditingController();
  final _eventId = TextEditingController();
  String _channel = 'System';
  int _level = -1;
  DateTimeRange? _dates;
  final List<Map> _rows = [];
  Map<String, dynamic> _filters = {};
  bool _more = false;
  bool _busy = false;
  bool _loaded = false;
  String? _error;
  DateTime? _lastUpdated;

  bool get _active => mounted && widget.active;

  String t(String en, String ru) => widget.text(en, ru);

  @override
  void didUpdateWidget(covariant WindowsEvents oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!widget.canReadSecurity && _channel == 'Security') {
      _channel = 'System';
      _clear();
    }
  }

  @override
  void dispose() {
    _source.dispose();
    _eventId.dispose();
    super.dispose();
  }

  Future<Map<String, dynamic>> _read(Map<String, dynamic> filters) =>
      widget.admin.read('events_${_channel.toLowerCase()}',
          'yesdesk-windows-events.ps1', () => _active, filters);

  void _clear() {
    _rows.clear();
    _lastUpdated = null;
    _more = false;
    _loaded = false;
    _error = null;
  }

  Future<void> _load({bool append = false}) async {
    if (_busy || !_active) return;
    final id = int.tryParse(_eventId.text.trim());
    if (!append &&
        _eventId.text.trim().isNotEmpty &&
        (id == null || id < 0 || id > 65535)) {
      setState(() => _error = t('Invalid Event ID.', 'Неверный Event ID.'));
      return;
    }
    final dates = _dates;
    final filters = append
        ? _filters
        : <String, dynamic>{
            'source': _source.text.trim(),
            'eventId': id,
            'level': _level < 0 ? null : _level,
            if (dates != null) ...{
              'since': dates.start.toUtc().toIso8601String(),
              'until':
                  DateTime(dates.end.year, dates.end.month, dates.end.day + 1)
                      .toUtc()
                      .toIso8601String(),
            },
          };
    setState(() {
      _busy = true;
      _error = null;
    });
    final channel = _channel;
    try {
      final result = await _read({
        ...filters,
        if (append) 'before': _rows.last['record'],
      });
      if (!mounted || channel != _channel) return;
      final rows = _eventRows(result);
      setState(() {
        if (!append) _rows.clear();
        _filters = filters;
        _rows.addAll(rows);
        _lastUpdated = DateTime.now();
        _more = result['more'] == true;
        _loaded = true;
      });
    } catch (error) {
      if (mounted) setState(() => _error = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  List<Map> _eventRows(Map<String, dynamic> result) => [
        for (final row in windowsResultRows(result))
          {...row, 'eventId': row['eventId'] ?? row['event_id']},
      ];

  Future<void> _details(Map row) async {
    if (_busy || !_active) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    final channel = _channel;
    try {
      final result = await _read({'record': row['record']});
      if (!_active || channel != _channel) return;
      final rows = _eventRows(result);
      final event = rows.singleOrNull;
      if (event == null ||
          ['time', 'source', 'eventId']
              .any((field) => event[field] != row[field])) {
        setState(() => _error = t(
            'The event is no longer available.', 'Событие больше недоступно.'));
        return;
      }
      await showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text('$_channel · ${event['eventId']}'),
          content: SizedBox(
            width: 650,
            child: SingleChildScrollView(
              child: SelectableText(
                [event['message'], event['xml']]
                    .whereType<String>()
                    .join('\n\n'),
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => _export([event]),
              child: Text(t('Export event', 'Экспорт события')),
            ),
            TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(t('Close', 'Закрыть')),
            ),
          ],
        ),
      );
    } catch (error) {
      if (mounted) setState(() => _error = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _export(List<Map> rows) async {
    final channel = _channel;
    final snapshot = List<Map>.of(rows);
    try {
      final path = await FilePicker.platform.saveFile(
        fileName: 'yesdesk-$channel.csv',
        type: FileType.custom,
        allowedExtensions: ['csv'],
      );
      if (path == null) return;
      String cell(Object? value) {
        final raw = value?.toString() ?? '';
        final safe =
            RegExp(r'^\s*[=+\-@]|^[\t\r\n]').hasMatch(raw) ? "'$raw" : raw;
        return '"' + safe.replaceAll('"', '""') + '"';
      }

      const columns = [
        'time',
        'eventId',
        'level',
        'source',
        'record',
        'message'
      ];
      final lines = [
        ['channel', ...columns].map(cell).join(','),
        for (final row in snapshot)
          [channel, for (final field in columns) row[field]]
              .map(cell)
              .join(','),
      ];
      await File(path).writeAsString(
        '\uFEFF' + lines.join('\r\n') + '\r\n',
        flush: true,
      );
    } catch (error) {
      if (mounted) setState(() => _error = windowsAdminError(error, t));
    }
  }

  Map<int, String> get _levels => {
        -1: t('All levels', 'Все уровни'),
        0: t('Log always', 'Всегда записывать (уровень 0)'),
        1: t('Critical', 'Критический'),
        2: t('Error', 'Ошибка'),
        3: t('Warning', 'Предупреждение'),
        4: t('Information', 'Сведения'),
        5: t('Verbose', 'Подробный'),
      };

  Future<void> _pickDates() async {
    final selected = await showDateRangePicker(
      context: context,
      firstDate: DateTime(2000),
      lastDate: DateTime.now(),
      initialDateRange: _dates,
    );
    if (mounted && selected != null) setState(() => _dates = selected);
  }

  @override
  Widget build(BuildContext context) => Column(children: [
        Padding(
          padding: const EdgeInsets.all(8),
          child: Wrap(
            spacing: 10,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              DropdownButton<String>(
                value: _channel,
                items: [
                  for (final channel in [
                    'System',
                    'Application',
                    if (widget.canReadSecurity) 'Security',
                  ])
                    DropdownMenuItem(value: channel, child: Text(channel)),
                ],
                onChanged: _busy
                    ? null
                    : (channel) => setState(() {
                          _channel = channel!;
                          _clear();
                        }),
              ),
              DropdownButton<int>(
                value: _level,
                items: [
                  for (final level in _levels.entries)
                    DropdownMenuItem(
                        value: level.key, child: Text(level.value)),
                ],
                onChanged:
                    _busy ? null : (level) => setState(() => _level = level!),
              ),
              SizedBox(
                width: 170,
                child: TextField(
                  enabled: !_busy,
                  controller: _source,
                  decoration:
                      InputDecoration(labelText: t('Source', 'Источник')),
                ),
              ),
              SizedBox(
                width: 95,
                child: TextField(
                  enabled: !_busy,
                  controller: _eventId,
                  keyboardType: TextInputType.number,
                  decoration: const InputDecoration(labelText: 'Event ID'),
                ),
              ),
              TextButton(
                onPressed: _busy ? null : _pickDates,
                child: Text(_dates == null
                    ? t('Period', 'Период')
                    : '${MaterialLocalizations.of(context).formatCompactDate(_dates!.start)}'
                        ' – ${MaterialLocalizations.of(context).formatCompactDate(_dates!.end)}'),
              ),
              if (_dates != null)
                IconButton(
                  onPressed: _busy ? null : () => setState(() => _dates = null),
                  tooltip: t('Clear period', 'Сбросить период'),
                  icon: const Icon(Icons.clear),
                ),
              TextButton(
                onPressed: _busy ? null : () => _load(),
                child: Text(t('Load', 'Загрузить')),
              ),
              TextButton(
                onPressed: _busy || _rows.isEmpty ? null : () => _export(_rows),
                child: Text(
                    t('Export loaded events', 'Экспорт загруженных событий')),
              ),
            ],
          ),
        ),
        if (_busy) const LinearProgressIndicator(),
        if (_lastUpdated case final DateTime time)
          Text(windowsUpdatedAt(time, t)),
        if (_error case final String error)
          Padding(
            padding: const EdgeInsets.all(8),
            child: SelectableText(error, maxLines: 5),
          ),
        if (_loaded && _rows.isEmpty)
          Text(t('No matching events', 'События не найдены')),
        Expanded(
          child: ManagementTable(
            headings: [
              t('Time', 'Время'),
              'Event ID',
              t('Source', 'Источник'),
              t('Level', 'Уровень')
            ],
            rowCount: _rows.length,
            cells: (index) {
              final row = _rows[index];
              return [
                formatYesDeskTime(row['time'], seconds: true),
                row['eventId'].toString(),
                row['source']?.toString() ?? '—',
                _levels[row['level']] ?? row['level']?.toString() ?? '—',
              ];
            },
            onOpen: _busy ? null : (index) => _details(_rows[index]),
          ),
        ),
        if (_more)
          TextButton(
            onPressed: _busy ? null : () => _load(append: true),
            child: Text(t('Load more', 'Загрузить ещё')),
          ),
      ]);
}
