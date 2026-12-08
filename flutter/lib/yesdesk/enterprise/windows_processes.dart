import 'dart:async';

import 'package:flutter/material.dart';

import 'corporate_session.dart';
import 'windows_admin.dart';
import 'management_table.dart';

class WindowsProcesses extends StatefulWidget {
  const WindowsProcesses(
      {super.key, required this.admin, required this.text, this.active = true});

  final WindowsAdmin admin;
  final bool active;
  final String Function(String, String) text;

  @override
  State<WindowsProcesses> createState() => _WindowsProcessesState();
}

class _WindowsProcessesState extends State<WindowsProcesses> {
  static const _asset = 'yesdesk-windows-processes.ps1';
  Timer? _timer;
  List<Map> _rows = [];
  String _query = '';
  String _sort = 'cpu';
  bool _ascending = false;
  late bool _auto = widget.admin.native;
  bool _truncated = false;
  bool _busy = false;
  bool _confirming = false;
  int _readFailures = 0;
  String? _error;
  DateTime? _lastUpdated;

  bool get _active => mounted && widget.active;

  String t(String en, String ru) => widget.text(en, ru);

  @override
  void initState() {
    super.initState();
    _activate();
  }

  @override
  void didUpdateWidget(covariant WindowsProcesses oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.active != widget.active) _activate();
  }

  void _activate() {
    _timer?.cancel();
    _timer = null;
    if (!widget.active) return;
    if (_lastUpdated == null && _error == null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (_active) _load();
      });
    }
    _timer = Timer.periodic(const Duration(seconds: 30), (_) {
      if (_active && _auto && !_confirming) _load();
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _load() async {
    if (_busy || !_active) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final result =
          await widget.admin.read('process_list', _asset, () => _active);
      if (mounted) {
        setState(() {
          _rows = windowsResultRows(result);
          _lastUpdated = DateTime.now();
          _readFailures = 0;
          _truncated = result['truncated'] == true;
        });
      }
    } catch (error) {
      if (mounted) {
        setState(() {
          _error = windowsAdminError(error, t);
          if (_error != null) _readFailures++;
          if (_readFailures >= 3 ||
              (error is CorporateApiError && error.statusCode == 429)) {
            _auto = false;
          }
        });
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _stop(Map process, {bool restart = false}) async {
    final label = restart
        ? t('Restart application', 'Перезапустить приложение')
        : t('End process', 'Завершить процесс');
    _confirming = true;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(label),
        content: Text('${process['name']} · PID ${process['pid']}\n'
            '${t('Unsaved work may be lost.', 'Несохранённые данные могут быть потеряны.')}'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(t('Cancel', 'Отмена')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: Text(label),
          ),
        ],
      ),
    );
    _confirming = false;
    if (!_active || confirmed != true) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final result = await widget.admin
          .run(restart ? 'process_restart' : 'process_stop', _asset, {
        'pid': process['pid'],
        'started': process['started'],
      });
      if (result[restart ? 'restarted' : 'stopped'] != true) {
        throw StateError(t('Windows did not confirm exit.',
            'Windows не подтвердила завершение.'));
      }
      if (mounted) {
        setState(() {
          if (result['result_audited'] == false) {
            _error = t(
                'Process ended. The result could not be written to the audit log.',
                'Процесс завершён. Не удалось записать результат в аудит.');
          }
          _rows.removeWhere((row) =>
              row['pid'] == process['pid'] &&
              row['started'] == process['started']);
        });
      }
    } catch (error) {
      if (mounted) setState(() => _error = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  String _start(String value) {
    final parts =
        RegExp(r'^([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})')
            .firstMatch(value);
    if (parts == null) return '—';
    final time = DateTime.utc(
        int.parse(parts[1]!),
        int.parse(parts[2]!),
        int.parse(parts[3]!),
        int.parse(parts[4]!),
        int.parse(parts[5]!),
        int.parse(parts[6]!));
    return time.toLocal().toString().split('.').first;
  }

  int _compare(Map a, Map b) {
    if (_sort == 'cpu' && (a['pid'] == 0 || b['pid'] == 0)) {
      return (a['pid'] == 0 ? 1 : 0).compareTo(b['pid'] == 0 ? 1 : 0);
    }
    final left = a[_sort];
    final right = b[_sort];
    if (left == null) return right == null ? 0 : 1;
    if (right == null) return -1;
    final order = left is num && right is num
        ? left.compareTo(right)
        : left
            .toString()
            .toLowerCase()
            .compareTo(right.toString().toLowerCase());
    return _ascending ? order : -order;
  }

  @override
  Widget build(BuildContext context) {
    final rows = _rows
        .where((row) => row.entries.any((entry) =>
            entry.key != 'started' &&
            (entry.value?.toString().toLowerCase().contains(_query) ?? false)))
        .toList()
      ..sort(_compare);
    final columns = {
      'name': t('Name', 'Название'),
      'pid': 'PID',
      'cpu': 'CPU %',
      'ram': 'RAM',
      'user': t('User', 'Пользователь'),
      'path': t('Program path', 'Путь программы'),
      'started_at': t('Started', 'Запуск'),
    };
    return Column(children: [
      Padding(
        padding: const EdgeInsets.all(8),
        child: Wrap(
          spacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            SizedBox(
              width: 190,
              child: TextField(
                onChanged: (value) =>
                    setState(() => _query = value.trim().toLowerCase()),
                decoration: InputDecoration(labelText: t('Search', 'Поиск')),
              ),
            ),
            DropdownButton<String>(
              value: _sort,
              items: [
                for (final column in columns.entries)
                  DropdownMenuItem(
                      value: column.key, child: Text(column.value)),
              ],
              onChanged: (value) => setState(() => _sort = value!),
            ),
            IconButton(
              tooltip: t('Reverse sort', 'Обратная сортировка'),
              onPressed: () => setState(() => _ascending = !_ascending),
              icon:
                  Icon(_ascending ? Icons.arrow_upward : Icons.arrow_downward),
            ),
            IconButton(
              tooltip: t('Refresh', 'Обновить'),
              onPressed: _busy ? null : _load,
              icon: const Icon(Icons.refresh),
            ),
            FilterChip(
              label: Text(t('Auto refresh', 'Автообновление')),
              selected: _auto,
              onSelected: (value) => setState(() {
                _auto = value;
                _readFailures = 0;
              }),
            ),
          ],
        ),
      ),
      if (_busy) const LinearProgressIndicator(),
      if (_lastUpdated case final DateTime time)
        Text(windowsUpdatedAt(time, t)),
      if (_truncated)
        Text(t('Partial process list', 'Показана часть процессов')),
      if (_error case final String error)
        Padding(
            padding: const EdgeInsets.all(8),
            child: SelectableText(error, maxLines: 5)),
      Expanded(
        child: ManagementTable(
          headings: columns.values.toList(),
          rowCount: rows.length,
          cells: (index) {
            final row = rows[index];
            final ram = row['ram'] as num?;
            return [
              row['name']?.toString() ?? '—',
              row['pid'].toString(),
              row['pid'] == 0 ? '—' : row['cpu']?.toString() ?? '—',
              ram == null ? '—' : (ram / (1 << 20)).toStringAsFixed(1) + ' MiB',
              row['user']?.toString() ?? '—',
              row['path']?.toString() ?? '—',
              _start(row['started_at']?.toString() ?? ''),
            ];
          },
          action: (index) {
            final row = rows[index];
            final allowed = row['started'] != null;
            final reason = (row['pid'] as num? ?? 0) <= 4
                ? t('System process', 'Системный процесс')
                : row['started_at'] != null && row['path'] != null
                    ? t('Protected process', 'Защищённый процесс')
                    : t('Required process data is unavailable',
                        'Отсутствуют необходимые данные');
            return Tooltip(
              message: allowed
                  ? t('Process actions', 'Действия с процессом')
                  : reason,
              child: PopupMenuButton<bool>(
                enabled: !_busy && allowed,
                onSelected: (restart) => _stop(row, restart: restart),
                itemBuilder: (_) => [
                  PopupMenuItem(
                      value: false,
                      child: Text(t('End process', 'Завершить процесс'))),
                  PopupMenuItem(
                      value: true,
                      enabled: row['restartable'] == true,
                      child: Text(row['restartable'] == true
                          ? t('Restart application', 'Перезапустить приложение')
                          : t('Restart unavailable for this application',
                              'Перезапуск этого приложения недоступен'))),
                ],
              ),
            );
          },
        ),
      ),
    ]);
  }
}
