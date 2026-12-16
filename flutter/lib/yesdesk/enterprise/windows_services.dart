import 'package:flutter/material.dart';

import 'windows_admin.dart';
import 'management_table.dart';

class WindowsServices extends StatefulWidget {
  const WindowsServices(
      {super.key, required this.admin, required this.text, this.active = true});

  final WindowsAdmin admin;
  final bool active;
  final String Function(String, String) text;

  @override
  State<WindowsServices> createState() => _WindowsServicesState();
}

class _WindowsServicesState extends State<WindowsServices> {
  static const _asset = 'yesdesk-windows-services.ps1';
  List<Map> _rows = [];
  Set<String> _allowed = {};
  Map _maintenance = {};
  String _query = '';
  String? _state;
  bool _onlyManaged = false;
  String _sort = 'display';
  bool _ascending = true;
  bool _truncated = false;
  String? _error;
  DateTime? _lastUpdated;

  bool get _active => mounted && widget.active;
  bool _busy = false;

  String t(String en, String ru) => widget.text(en, ru);

  @override
  void initState() {
    super.initState();
    _activate();
  }

  @override
  void didUpdateWidget(covariant WindowsServices oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.active != widget.active) _activate();
  }

  void _activate() {
    if (!widget.active) return;
    if (_lastUpdated == null && _error == null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (_active) _run('service_list');
      });
    }
  }

  Future<void> _run(String operation,
      [Map<String, dynamic>? args, bool maintenance = false]) async {
    if (_busy || !_active) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      if (args != null) {
        final response = maintenance
            ? await widget.admin.runMaintenance(operation, args)
            : await widget.admin.run(operation, _asset, args);
        if (response['changed'] != true) {
          throw StateError(t('Windows did not confirm the change.',
              'Windows не подтвердила изменение.'));
        }
        if (mounted && response['result_audited'] == false) {
          setState(() => _error = t(
              'Service changed. The result could not be written to the audit log.',
              'Служба изменена. Не удалось записать результат в аудит.'));
        }
      }
      if (!_active || (args != null && widget.admin.promptCredential != null))
        return;
      final response =
          await widget.admin.read('service_list', _asset, () => _active);
      if (!mounted) return;
      setState(() {
        _rows = windowsResultRows(response);
        _truncated = response['truncated'] == true;
        final allowed = response['allowed'];
        _allowed = allowed is List ? allowed.whereType<String>().toSet() : {};
        _maintenance = response['maintenance'] as Map? ?? {};
        _lastUpdated = DateTime.now();
      });
    } catch (error) {
      if (mounted) setState(() => _error = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Map<String, String> get _actions => {
        'start': t('Start', 'Запустить'),
        'stop': t('Stop', 'Остановить'),
        'restart': t('Restart', 'Перезапустить'),
        'pause': t('Pause', 'Приостановить'),
        'continue': t('Continue', 'Продолжить'),
        'Automatic': t('Automatic startup', 'Автоматический запуск'),
        'DelayedAuto':
            t('Delayed automatic startup', 'Автоматически (отложенный запуск)'),
        'Manual': t('Manual startup', 'Ручной запуск'),
        'Disabled': t('Disable startup', 'Отключить запуск'),
      };

  bool _isMode(String action) =>
      ['Automatic', 'DelayedAuto', 'Manual', 'Disabled'].contains(action);

  String _operation(String action) =>
      _isMode(action) ? 'service_mode' : 'service_$action';

  bool _canMaintain(Map row, String action) =>
      (_maintenance[row['name'].toString().toLowerCase()] as List?)
          ?.contains(_operation(action)) ==
      true;

  Future<void> _confirm(Map row, String action) async {
    final personal = _canAct(row, action);
    final maintenance = _canMaintain(row, action);
    final choice = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(_actions[action]!),
        content: Text('${row['display']} (${row['name']})'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(t('Cancel', 'Отмена')),
          ),
          if (personal)
            FilledButton(
              onPressed: () => Navigator.pop(context, false),
              child: Text(maintenance
                  ? t('Personal access', 'Личный доступ')
                  : t('Confirm', 'Подтвердить')),
            ),
          if (maintenance)
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(t('Device maintenance', 'Обслуживание устройства')),
            ),
        ],
      ),
    );
    if (!_active || choice == null) return;
    await _run(
        _operation(action),
        {
          'service': row['name'],
          if (_isMode(action)) 'mode': action,
        },
        choice);
  }

  String _stateLabel(Object? state) => switch (state) {
        'Running' => t('Running', 'Работает'),
        'Stopped' => t('Stopped', 'Остановлена'),
        'Paused' => t('Paused', 'Приостановлена'),
        'Start Pending' || 'StartPending' => t('Starting', 'Запускается'),
        'Stop Pending' || 'StopPending' => t('Stopping', 'Останавливается'),
        _ => state?.toString() ?? '—',
      };

  bool _canAct(Map row, String action) {
    if (row['manageable'] == false ||
        !_allowed.contains(row['name'].toString().toLowerCase())) return false;
    final capabilities = row['actions'];
    final mode =
        ['Automatic', 'DelayedAuto', 'Manual', 'Disabled'].contains(action);
    if (capabilities is Map) {
      final key = mode ? 'mode' : action;
      return capabilities.containsKey(key) && capabilities[key] == null;
    }
    return switch (action) {
      'start' => row['status'] == 'Stopped' && row['mode'] != 'Disabled',
      'stop' || 'restart' => row['status'] == 'Running',
      'pause' || 'continue' => false,
      _ => true,
    };
  }

  Future<void> _properties(Map row) => showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(row['display']?.toString() ?? row['name'].toString()),
          content: SingleChildScrollView(
            child: SelectableText([
              row['description'],
              t('Account', 'Учётная запись'),
              row['account'] ?? '—',
              t('Executable', 'Исполняемый файл'),
              row['path'] ?? '—',
              if (row['pid'] is num && row['pid'] > 0) 'PID ${row['pid']}',
              t('Dependencies', 'Зависимости'),
              if (row['dependencies'] case final List dependencies)
                dependencies.join(', ')
              else
                '—',
              if (!_allowed.contains(row['name'].toString().toLowerCase()) &&
                  row['manageable'] != false)
                t('Disabled by Management policy',
                    'Запрещено политикой Management'),
              if (row['actions'] case final Map actions)
                for (final entry in actions.entries)
                  if (entry.value case final String reason)
                    '${_actions[entry.key] ?? t('Change startup mode', 'Изменить тип запуска')} · '
                        '${windowsAdminError(WindowsAdminFailure(reason), t)}',
            ].whereType<String>().join('\n')),
          ),
        ),
      );

  @override
  Widget build(BuildContext context) {
    final rows = _rows
        .where((row) =>
            (!_onlyManaged ||
                _actions.keys.any((action) =>
                    (_canAct(row, action) || _canMaintain(row, action)))) &&
            (switch (_state) {
              null => true,
              'Auto' => ['Auto', 'DelayedAuto'].contains(row['mode']),
              'Manual' || 'Disabled' => row['mode'] == _state,
              _ => row['status'] == _state,
            }) &&
            '${row['name']} ${row['display']} ${row['description']}'
                .toLowerCase()
                .contains(_query))
        .toList()
      ..sort((left, right) {
        final a = (left[_sort]?.toString() ?? '').toLowerCase();
        final b = (right[_sort]?.toString() ?? '').toLowerCase();
        return _ascending ? a.compareTo(b) : b.compareTo(a);
      });
    final actions = _actions;
    return Column(children: [
      Padding(
        padding: const EdgeInsets.all(8),
        child: Wrap(
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 8,
            children: [
              SizedBox(
                width: 220,
                child: TextField(
                  decoration: InputDecoration(labelText: t('Search', 'Поиск')),
                  onChanged: (value) =>
                      setState(() => _query = value.trim().toLowerCase()),
                ),
              ),
              FilterChip(
                label: Text(t('Manageable only', 'Только управляемые')),
                selected: _onlyManaged,
                onSelected: (value) => setState(() => _onlyManaged = value),
              ),
              DropdownButton<String>(
                value: _state,
                hint: Text(t('All states', 'Все состояния')),
                items: [
                  DropdownMenuItem<String>(
                      child: Text(t('All states', 'Все состояния'))),
                  for (final state in ['Running', 'Stopped', 'Paused'])
                    DropdownMenuItem(
                        value: state, child: Text(_stateLabel(state))),
                  DropdownMenuItem(
                      value: 'Auto',
                      child: Text(t('Automatic', 'Автоматический запуск'))),
                  DropdownMenuItem(
                      value: 'Manual',
                      child: Text(t('Manual', 'Ручной запуск'))),
                  DropdownMenuItem(
                      value: 'Disabled',
                      child: Text(t('Disabled', 'Отключённые'))),
                ],
                onChanged: (value) => setState(() => _state = value),
              ),
              DropdownButton<String>(
                value: _sort,
                items: [
                  DropdownMenuItem(
                      value: 'display', child: Text(t('Name', 'Название'))),
                  DropdownMenuItem(
                      value: 'name', child: Text(t('Service', 'Служба'))),
                  DropdownMenuItem(
                      value: 'status', child: Text(t('State', 'Состояние'))),
                  DropdownMenuItem(
                      value: 'mode', child: Text(t('Startup', 'Тип запуска'))),
                ],
                onChanged: (value) => setState(() => _sort = value!),
              ),
              IconButton(
                tooltip: t('Reverse sort', 'Обратная сортировка'),
                onPressed: () => setState(() => _ascending = !_ascending),
                icon: Icon(
                    _ascending ? Icons.arrow_upward : Icons.arrow_downward),
              ),
              IconButton(
                onPressed: _busy ? null : () => _run('service_list'),
                tooltip: t('Refresh', 'Обновить'),
                icon: const Icon(Icons.refresh),
              ),
            ]),
      ),
      if (_busy) const LinearProgressIndicator(),
      if (_lastUpdated case final DateTime time)
        Text(_error == null
            ? windowsUpdatedAt(time, t)
            : t('Previous data', 'Предыдущие данные') +
                ' · ' +
                windowsUpdatedAt(time, t)),
      if (_truncated) Text(t('Partial service list', 'Показана часть служб')),
      if (_error case final String error)
        Padding(
            padding: const EdgeInsets.all(8),
            child: SelectableText(error, maxLines: 5)),
      if (rows.isEmpty && !_busy && _error == null && _lastUpdated != null)
        Text(t('No matching services.', 'Подходящие службы отсутствуют.')),
      Expanded(
        child: ManagementTable(
          headings: [
            t('Name', 'Название'),
            t('Service', 'Служба'),
            t('Description', 'Описание'),
            t('State', 'Состояние'),
            t('Startup', 'Тип запуска'),
          ],
          rowCount: rows.length,
          cells: (index) {
            final row = rows[index];
            final mode = switch (row['mode']) {
              'Auto' => t('Automatic', 'Автоматически'),
              'DelayedAuto' =>
                t('Automatic (delayed)', 'Автоматически (отложенный запуск)'),
              'Manual' => t('Manual', 'Вручную'),
              'Disabled' => t('Disabled', 'Отключена'),
              final value => value?.toString() ?? '—',
            };
            return [
              row['display']?.toString() ?? '—',
              row['name']?.toString() ?? '—',
              row['description']?.toString() ?? '—',
              _stateLabel(row['status']),
              mode,
            ];
          },
          action: (index) {
            final row = rows[index];
            return PopupMenuButton<String>(
              enabled: !_busy,
              onSelected: (action) {
                if (action == 'properties') {
                  _properties(row);
                } else {
                  _confirm(row, action);
                }
              },
              itemBuilder: (context) => [
                PopupMenuItem(
                    value: 'properties',
                    child: Text(t('Properties', 'Свойства'))),
                for (final action in actions.entries)
                  if (_error == null &&
                      (_canAct(row, action.key) ||
                          _canMaintain(row, action.key)))
                    PopupMenuItem(value: action.key, child: Text(action.value)),
              ],
            );
          },
        ),
      ),
    ]);
  }
}
