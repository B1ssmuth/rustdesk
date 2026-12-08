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
  String _query = '';
  String? _state;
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

  Future<void> _run(String operation, [Map<String, dynamic>? args]) async {
    if (_busy || !_active) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      if (args != null) {
        final response = await widget.admin.run(operation, _asset, args);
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
        _lastUpdated = DateTime.now();
        if (!_rows.any((row) => row['status'] == _state)) _state = null;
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
        'Automatic': t('Automatic startup', 'Автоматический запуск'),
        'DelayedAuto':
            t('Delayed automatic startup', 'Автоматически (отложенный запуск)'),
        'Manual': t('Manual startup', 'Ручной запуск'),
        'Disabled': t('Disable startup', 'Отключить запуск'),
      };

  Future<void> _confirm(Map row, String action) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(_actions[action]!),
        content: Text('${row['display']} (${row['name']})'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(t('Cancel', 'Отмена')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: Text(t('Confirm', 'Подтвердить')),
          ),
        ],
      ),
    );
    if (!_active || confirmed != true) return;
    final mode =
        ['Automatic', 'DelayedAuto', 'Manual', 'Disabled'].contains(action);
    await _run(mode ? 'service_mode' : 'service_$action', {
      'service': row['name'],
      if (mode) 'mode': action,
    });
  }

  String _stateLabel(Object? state) => switch (state) {
        'Running' => t('Running', 'Работает'),
        'Stopped' => t('Stopped', 'Остановлена'),
        'Paused' => t('Paused', 'Приостановлена'),
        'Start Pending' || 'StartPending' => t('Starting', 'Запускается'),
        'Stop Pending' || 'StopPending' => t('Stopping', 'Останавливается'),
        _ => state?.toString() ?? '—',
      };

  @override
  Widget build(BuildContext context) {
    final rows = _rows
        .where((row) =>
            (_state == null || row['status'] == _state) &&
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
              DropdownButton<String>(
                value: _state,
                hint: Text(t('All states', 'Все состояния')),
                items: [
                  DropdownMenuItem<String>(
                      child: Text(t('All states', 'Все состояния'))),
                  for (final state in _rows
                      .map((row) => row['status'])
                      .whereType<String>()
                      .toSet())
                    DropdownMenuItem(
                        value: state, child: Text(_stateLabel(state))),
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
        Text(windowsUpdatedAt(time, t)),
      if (_truncated) Text(t('Partial service list', 'Показана часть служб')),
      if (_error case final String error)
        Padding(
            padding: const EdgeInsets.all(8),
            child: SelectableText(error, maxLines: 5)),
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
            final permitted = row['manageable'] != false &&
                _allowed.contains(row['name'].toString().toLowerCase());
            final reason = row['manageable'] == false
                ? t('Protected service or unavailable configuration',
                    'Защищённая служба или недоступна её конфигурация')
                : t('Disabled by policy or requires an agent update',
                    'Запрещено политикой или требуется обновление агента');
            return Tooltip(
                message: permitted
                    ? t('Service actions', 'Действия со службой')
                    : reason,
                child: PopupMenuButton<String>(
                  enabled: !_busy && permitted,
                  onSelected: (action) => _confirm(row, action),
                  itemBuilder: (context) => [
                    for (final action in actions.entries)
                      PopupMenuItem(
                        value: action.key,
                        enabled: switch (action.key) {
                          'start' => row['status'] == 'Stopped' &&
                              row['mode'] != 'Disabled',
                          'stop' || 'restart' => row['status'] == 'Running',
                          _ => true,
                        },
                        child: Text(action.value),
                      ),
                  ],
                ));
          },
        ),
      ),
    ]);
  }
}
