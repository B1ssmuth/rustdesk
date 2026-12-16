import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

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
  String _filter = 'all';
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

  Future<void> _stop(Map process,
      {bool restart = false, bool maintenance = false}) async {
    final label = restart
        ? t('Restart application', 'Перезапустить приложение')
        : t('End process', 'Завершить процесс');
    _confirming = true;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(label),
        content: Text('${process['name']} · PID ${process['pid']}\n'
            '${t('Unsaved work may be lost.', 'Несохранённые данные могут быть потеряны.')}'
            '${maintenance ? "\n${t('Windows will ask for confirmation in the selected session.', 'Windows запросит подтверждение в выбранном сеансе.')}" : ""}'),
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
      final result = maintenance
          ? await widget.admin.runMaintenance('process_restart', {
              'pid': process['pid'],
              'started': process['started_at'],
              'session': process['session'],
              'image': process['path'],
            })
          : await widget.admin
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

  Future<void> _priority(Map row) async {
    final selected = await showDialog<String>(
      context: context,
      builder: (context) => SimpleDialog(
        title: Text(t('Process priority', 'Приоритет процесса')),
        children: [
          for (final (value, label) in [
            ('idle', t('Low', 'Низкий')),
            ('below_normal', t('Below normal', 'Ниже обычного')),
            ('normal', t('Normal', 'Обычный')),
            ('above_normal', t('Above normal', 'Выше обычного')),
            ('high', t('High', 'Высокий')),
          ])
            SimpleDialogOption(
              onPressed: () => Navigator.pop(context, value),
              child: Text(label),
            ),
        ],
      ),
    );
    if (selected == null || !_active || _busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.admin.run('process_priority', _asset, {
        'pid': row['pid'],
        'started': row['priority_started'],
        'priority': selected,
      });
    } catch (error) {
      if (_active) setState(() => _error = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _details(Map row) {
    final stop = row['stop_reason'] as String?;
    final restart = row['restart_reason'] as String?;
    final priority = row['priority_reason'] as String?;
    final maintenance = row['maintenance_restart_reason'] as String?;
    return showDialog<void>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(row['name']?.toString() ?? 'PID ${row['pid']}'),
        content: SingleChildScrollView(
            child: SelectableText([
          'PID ${row['pid']}',
          if (row['user'] != null) row['user'].toString(),
          if (row['session'] != null)
            '${t('Session', 'Сеанс')} ${row['session']}',
          if (row['path'] != null) row['path'].toString(),
          '${t('Started', 'Запуск')} · ${_start(row['started_at']?.toString() ?? '')}',
          if (stop != null)
            '${t('End process', 'Завершить процесс')} · ${windowsAdminError(WindowsAdminFailure(stop), t)}',
          if (priority != null)
            '${t('Change priority', 'Изменить приоритет')} · ${windowsAdminError(WindowsAdminFailure(priority), t)}',
          if (restart != null)
            '${t('Restart as operator', 'Перезапуск от имени оператора')} · ${windowsAdminError(WindowsAdminFailure(restart), t)}',
          if (maintenance != null)
            '${t('Restart in user session', 'Перезапуск в сеансе пользователя')} · ${windowsAdminError(WindowsAdminFailure(maintenance), t)}',
        ].join('\n'))),
      ),
    );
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
        .where((row) => switch (_filter) {
              'managed' => row['started'] != null,
              'user' => (row['session'] as num? ?? 0) > 0,
              'system' => row['session'] == 0,
              _ => true,
            })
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
      'session': t('Session', 'Сеанс'),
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
              value: _filter,
              items: [
                DropdownMenuItem(
                    value: 'managed',
                    child: Text(t('Manageable', 'Управляемые'))),
                DropdownMenuItem(
                    value: 'all',
                    child: Text(t('All processes', 'Все процессы'))),
                if (widget.admin.native) ...[
                  DropdownMenuItem(
                      value: 'user',
                      child: Text(t('User processes', 'Пользовательские'))),
                  DropdownMenuItem(
                      value: 'system',
                      child: Text(t('System processes', 'Системные'))),
                ],
              ],
              onChanged: (value) => setState(() => _filter = value!),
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
        Text(_error == null
            ? windowsUpdatedAt(time, t)
            : t('Previous data', 'Предыдущие данные') +
                ' · ' +
                windowsUpdatedAt(time, t)),
      if (_truncated)
        Text(t('Partial process list', 'Показана часть процессов')),
      if (_error case final String error)
        Padding(
            padding: const EdgeInsets.all(8),
            child: SelectableText(error, maxLines: 5)),
      if (rows.isEmpty && !_busy && _error == null && _lastUpdated != null)
        Text(t('No matching processes.', 'Подходящие процессы отсутствуют.')),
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
              row['session']?.toString() ?? '—',
              row['path']?.toString() ?? '—',
              _start(row['started_at']?.toString() ?? ''),
            ];
          },
          action: (index) {
            final row = rows[index];
            final actions = {
              'details': t('Details', 'Сведения'),
              'pid': t('Copy PID', 'Копировать PID'),
              if (row['path'] != null)
                'path': t('Copy path', 'Копировать путь'),
              if (row['priority_started'] != null)
                'priority': t('Change priority', 'Изменить приоритет'),
              if (row['started'] != null && _error == null)
                'stop': t('End process', 'Завершить процесс'),
              if (row['started'] != null &&
                  row['restartable'] == true &&
                  _error == null)
                'restart': t('Restart application', 'Перезапустить приложение'),
              if (row['maintenance_restart'] == true && _error == null)
                'restart_managed': t('Request restart in user session',
                    'Запросить перезапуск в сеансе пользователя'),
            };
            return PopupMenuButton<String>(
              enabled: !_busy,
              onSelected: (action) async {
                if (action == 'details') {
                  await _details(row);
                } else if (action == 'priority') {
                  await _priority(row);
                } else if (action == 'pid' || action == 'path') {
                  await Clipboard.setData(
                      ClipboardData(text: row[action].toString()));
                } else {
                  await _stop(row,
                      restart: action != 'stop',
                      maintenance: action == 'restart_managed');
                }
              },
              itemBuilder: (_) => [
                for (final action in actions.entries)
                  PopupMenuItem(value: action.key, child: Text(action.value)),
              ],
            );
          },
        ),
      ),
    ]);
  }
}
