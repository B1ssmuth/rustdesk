import 'package:flutter/material.dart';

import 'windows_admin.dart';

class WindowsServices extends StatefulWidget {
  const WindowsServices({super.key, required this.admin, required this.text});

  final WindowsAdmin admin;
  final String Function(String, String) text;

  @override
  State<WindowsServices> createState() => _WindowsServicesState();
}

class _WindowsServicesState extends State<WindowsServices> {
  static const _asset = 'yesdesk-windows-services.ps1';
  List<Map> _rows = [];
  Set<String> _allowed = {};
  String _query = '';
  String? _error;
  bool _busy = false;

  String t(String en, String ru) => widget.text(en, ru);

  @override
  void initState() {
    super.initState();
    _run('service_list');
  }

  Future<void> _run(String operation, [Map<String, dynamic>? args]) async {
    if (_busy) return;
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
      if (!mounted || (args != null && widget.admin.promptCredential != null))
        return;
      final response = await widget.admin.run('service_list', _asset);
      if (!mounted) return;
      setState(() {
        _rows = (response['rows'] as List).cast<Map>()
          ..sort((a, b) => a['display']
              .toString()
              .toLowerCase()
              .compareTo(b['display'].toString().toLowerCase()));
        _allowed = (response['allowed'] as List).cast<String>().toSet();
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
    if (!mounted || confirmed != true) return;
    final mode = ['Automatic', 'Manual', 'Disabled'].contains(action);
    await _run(mode ? 'service_mode' : 'service_$action', {
      'service': row['name'],
      if (mode) 'mode': action,
    });
  }

  @override
  Widget build(BuildContext context) {
    final rows = _rows
        .where((row) =>
            '${row['name']} ${row['display']}'.toLowerCase().contains(_query))
        .toList();
    final actions = _actions;
    return Column(children: [
      Padding(
        padding: const EdgeInsets.all(8),
        child: Row(children: [
          SizedBox(
            width: 220,
            child: TextField(
              decoration: InputDecoration(labelText: t('Search', 'Поиск')),
              onChanged: (value) =>
                  setState(() => _query = value.trim().toLowerCase()),
            ),
          ),
          IconButton(
            onPressed: _busy ? null : () => _run('service_list'),
            tooltip: t('Refresh', 'Обновить'),
            icon: const Icon(Icons.refresh),
          ),
        ]),
      ),
      if (_busy) const LinearProgressIndicator(),
      if (_error case final String error)
        Padding(
            padding: const EdgeInsets.all(8),
            child: SelectableText(error, maxLines: 5)),
      Expanded(
          child: ListView.builder(
        itemCount: rows.length,
        itemBuilder: (context, index) {
          final row = rows[index];
          final state = row['status'];
          final mode = switch (row['mode']) {
            'Auto' => t('Automatic', 'Автоматически'),
            'DelayedAuto' =>
              t('Automatic (delayed)', 'Автоматически (отложенный запуск)'),
            'Manual' => t('Manual', 'Вручную'),
            'Disabled' => t('Disabled', 'Отключена'),
            final value => value.toString(),
          };
          return ListTile(
            dense: true,
            title: Text('${row['display']}'),
            subtitle: SelectableText('${row['name']} · $state · $mode'),
            trailing: PopupMenuButton<String>(
              enabled: !_busy &&
                  _allowed.contains(row['name'].toString().toLowerCase()),
              tooltip: t('Service actions', 'Действия со службой'),
              onSelected: (action) => _confirm(row, action),
              itemBuilder: (context) => [
                for (final action in actions.entries)
                  PopupMenuItem(
                    value: action.key,
                    enabled: switch (action.key) {
                      'start' =>
                        state == 'Stopped' && row['mode'] != 'Disabled',
                      'stop' || 'restart' => state == 'Running',
                      _ => true,
                    },
                    child: Text(action.value),
                  ),
              ],
            ),
          );
        },
      )),
    ]);
  }
}
