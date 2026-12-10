import 'package:flutter/material.dart';

import 'corporate_session.dart';
import 'windows_admin.dart';

class WindowsDiagnostics extends StatefulWidget {
  const WindowsDiagnostics({
    super.key,
    required this.admin,
    required this.text,
    required this.active,
  });

  final WindowsAdmin admin;
  final String Function(String, String) text;
  final bool active;

  @override
  State<WindowsDiagnostics> createState() => _WindowsDiagnosticsState();
}

class _WindowsDiagnosticsState extends State<WindowsDiagnostics> {
  String _category = 'hardware';
  final _results = <String, (DateTime, Map<String, dynamic>)>{};
  final _errors = <String, String>{};
  bool _busy = false;
  Map? _capability;
  String? _notice;

  String t(String en, String ru) => widget.text(en, ru);

  Future<void> _load() async {
    if (_busy || !widget.active) return;
    final category = _category;
    setState(() => _busy = true);
    try {
      final capability = await widget.admin.agentStatus();
      if (!mounted || !widget.active) return;
      setState(() => _capability = capability);
      final result = await widget.admin.read('diagnostics', '',
          () => mounted && widget.active, {'category': category});
      windowsResultRows(result);
      if (!mounted) return;
      setState(() {
        _results[category] = (DateTime.now(), result);
        _errors.remove(category);
      });
    } catch (error) {
      final message = windowsAdminError(error, t);
      if (mounted && message != null) {
        setState(() => _errors[category] = message);
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<String?> _input(String title, String label, int limit) async {
    var value = '';
    return showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(title),
        content: TextField(
          autofocus: true,
          maxLength: limit,
          decoration: InputDecoration(labelText: label),
          onChanged: (text) => value = text,
          onSubmitted: (text) => Navigator.pop(context, text.trim()),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(t('Cancel', 'Отмена')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, value.trim()),
            child: Text(t('Continue', 'Продолжить')),
          ),
        ],
      ),
    );
  }

  Future<void> _probe(bool ping) async {
    if (_busy || !widget.active) return;
    final target = await _input(ping ? 'Ping' : 'DNS',
        ping ? t('IP address', 'IP-адрес') : t('DNS name', 'DNS-имя'), 253);
    if (!mounted || !widget.active || target == null || target.isEmpty) return;
    setState(() {
      _busy = true;
      _notice = null;
    });
    try {
      final result = await widget.admin.read(
        ping ? 'network_ping' : 'network_dns',
        '',
        () => mounted && widget.active,
        {'target': target},
      );
      final status = switch (result['status']) {
        'Success' => t('Reply received', 'Ответ получен'),
        'Resolved' => t('Name resolved', 'Имя разрешено'),
        'TimedOut' => t('Timed out', 'Истекло время ожидания'),
        'NoRecords' ||
        'HostNotFound' =>
          t('No DNS records found', 'Записи DNS не найдены'),
        _ => t('No successful reply', 'Успешный ответ не получен'),
      };
      if (mounted) {
        setState(() => _notice = [
              result['target'],
              status,
              if (result['milliseconds'] != null)
                '${result['milliseconds']} ms',
              ...(result['addresses'] as List? ?? []),
            ].join(' · '));
      }
    } catch (error) {
      final message = error is CorporateApiError && error.statusCode == 403
          ? t('Management denied the target or your permission.',
              'Management запретил адрес назначения или операцию.')
          : windowsAdminError(error, t);
      if (mounted) setState(() => _notice = message);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  String _actionLabel(String operation) => switch (operation) {
        'print_cancel' => t('Cancel print job', 'Отменить задание печати'),
        'session_notify' => t('Notify user', 'Уведомить пользователя'),
        'session_disconnect' => t('Disconnect RDP', 'Отключить RDP'),
        _ => t('Sign out user', 'Завершить сеанс пользователя'),
      };

  Future<void> _act(Map row, String operation) async {
    if (_busy || !widget.active || row['target'] is! String) return;
    final values = row['values'] as Map;
    final subject = values['username'] ?? values['name'];
    final label = _actionLabel(operation);
    final message = operation == 'session_notify'
        ? await _input(
            label, t('Message for $subject', 'Сообщение для $subject'), 400)
        : null;
    if (!mounted ||
        !widget.active ||
        operation == 'session_notify' && (message == null || message.isEmpty))
      return;
    final warning = switch (operation) {
      'session_disconnect' => t(
          'The RDP connection will close and the Windows session will stay open.',
          'RDP-подключение будет закрыто. Сеанс Windows продолжит работу.'),
      'session_logoff' => t('Unsaved work may be lost.',
          'Несохранённые данные могут быть потеряны.'),
      _ => '',
    };
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(label),
        content: Text([subject, warning, message]
            .whereType<String>()
            .where((value) => value.isNotEmpty)
            .join('\n')),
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
    if (!mounted || !widget.active || _busy || confirmed != true) return;
    setState(() {
      _busy = true;
      _notice = null;
    });
    try {
      final result = await widget.admin.run(operation, '', {
        'target': row['target'],
        if (operation.startsWith('session_')) 'session': values['session_id'],
        if (message != null) 'message': message,
      });
      if (mounted) {
        setState(() => _notice = result['accepted'] == true
            ? t('Windows accepted the notification.',
                'Windows приняла уведомление.')
            : t('Windows confirmed the change.',
                'Windows подтвердила изменение.'));
      }
    } catch (error) {
      if (mounted) setState(() => _notice = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
    await _load();
  }

  Map<String, String> get _sources => {
        'Win32_ComputerSystem': t('Computer', 'Компьютер'),
        'Win32_BIOS': 'BIOS',
        'Win32_BaseBoard': t('Motherboard', 'Материнская плата'),
        'Win32_Processor': t('Processor', 'Процессор'),
        'Win32_PhysicalMemory': t('Memory module', 'Модуль памяти'),
        'Win32_VideoController': t('Graphics', 'Видеоадаптер'),
        'Win32_OperatingSystem': t('Windows', 'Windows'),
        'Win32_NetworkAdapter': t('Network adapter', 'Сетевой адаптер'),
        'Win32_NetworkAdapterConfiguration':
            t('IP configuration', 'Настройки IP'),
        'Win32_IP4RouteTable': t('IPv4 route', 'Маршрут IPv4'),
        'MSFT_NetRoute': t('Route', 'Маршрут'),
        'Win32_DiskDrive': t('Physical disk', 'Физический диск'),
        'Win32_LogicalDisk': t('Volume', 'Том'),
        'Win32_QuickFixEngineering':
            t('Installed update', 'Установленное обновление'),
        'Win32_Tpm': 'TPM',
        'Win32_EncryptableVolume': 'BitLocker',
        'SoftwareLicensingProduct':
            t('Windows activation', 'Активация Windows'),
        'MSFT_NetTCPConnection': t('TCP connection', 'Соединение TCP'),
        'MSFT_PhysicalDisk': t('Disk health', 'Состояние накопителя'),
        'secure_boot': 'Secure Boot',
        'windows_session': t('Windows session', 'Сеанс Windows'),
        'update_status': t('Update status', 'Состояние обновлений'),
        'update_success':
            t('Last successful update', 'Последнее успешное обновление'),
        'update_error': t('Update failure', 'Ошибка обновления'),
        'Win32_PrintJob': t('Print job', 'Задание печати'),
        'Win32_Printer': t('Printer', 'Принтер'),
      };

  Widget _row(Map row) {
    final values = row['values'] as Map? ?? {};
    final size = int.tryParse(values['Size']?.toString() ?? '');
    final free = int.tryParse(values['FreeSpace']?.toString() ?? '');
    final usage = size != null && size > 0 && free != null
        ? (1 - free / size).clamp(0.0, 1.0).toDouble()
        : null;
    final actions = row['target'] == null
        ? const <String>[]
        : row['source'] == 'Win32_PrintJob'
            ? const ['print_cancel']
            : (row['actions'] as List? ?? []).whereType<String>().toList();
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4, horizontal: 12),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(
            _sources[row['source']] ??
                t('Windows information', 'Сведения Windows'),
            style: Theme.of(context).textTheme.titleSmall),
        SelectableText(values.entries
            .where((entry) => entry.value != null && entry.value != '')
            .map((entry) => '${entry.key} · ${entry.value}')
            .join('  ·  ')),
        if (actions.isNotEmpty && !_errors.containsKey(_category))
          Wrap(
            children: [
              for (final operation in actions)
                TextButton(
                  onPressed: _busy || !widget.active
                      ? null
                      : () => _act(row, operation),
                  child: Text(_actionLabel(operation)),
                ),
            ],
          ),
        if (usage != null) ...[
          LinearProgressIndicator(
            value: usage,
            color: usage >= .9 ? Theme.of(context).colorScheme.error : null,
          ),
          Text('${(usage * 100).round()}% ${t('used', 'занято')}'),
        ],
      ]),
    );
  }

  @override
  Widget build(BuildContext context) {
    final categories = {
      'hardware': t('Hardware', 'Оборудование'),
      'network': t('Network', 'Сеть'),
      'disks': t('Disks', 'Диски'),
      'updates': t('Windows Update', 'Обновления Windows'),
      'printers': t('Printers', 'Принтеры'),
      'sessions': t('Sessions', 'Сеансы'),
    };
    final result = _results[_category];
    final error = _errors[_category];
    final rows = result == null ? <Map>[] : windowsResultRows(result.$2);
    return Column(children: [
      Wrap(
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 8,
          children: [
            DropdownButton<String>(
              value: _category,
              items: [
                for (final item in categories.entries)
                  DropdownMenuItem(value: item.key, child: Text(item.value)),
              ],
              onChanged: _busy
                  ? null
                  : (value) => setState(() {
                        _category = value!;
                        _notice = null;
                      }),
            ),
            IconButton(
              onPressed: _busy || !widget.active ? null : _load,
              icon: const Icon(Icons.refresh),
              tooltip: t('Get data', 'Получить данные'),
            ),
            if (_category == 'network' && _capability?['ping'] == true)
              TextButton(
                  onPressed: _busy ? null : () => _probe(true),
                  child: const Text('Ping')),
            if (_category == 'network' && _capability?['dns'] == true)
              TextButton(
                  onPressed: _busy ? null : () => _probe(false),
                  child: const Text('DNS')),
          ]),
      if (_busy) const LinearProgressIndicator(),
      if (result != null) Text(windowsUpdatedAt(result.$1, t)),
      if (result != null && error != null)
        Text(t('Showing previous data', 'Показаны данные предыдущего запроса')),
      if (error != null) Text(error),
      if (_notice != null) SelectableText(_notice!),
      if (result?.$2['truncated'] == true ||
          (result?.$2['unavailable'] as List?)?.isNotEmpty == true)
        Text(t('Windows returned partial data',
            'Windows вернула неполные данные')),
      if (result == null && error == null && !_busy)
        Text(t('Request data from the workstation.',
            'Запросите данные с рабочей станции.')),
      if (result != null && rows.isEmpty)
        Text(t('Windows returned no entries.', 'Windows не вернула записей.')),
      Expanded(
        child: ListView.builder(
            itemCount: rows.length, itemBuilder: (_, i) => _row(rows[i])),
      ),
    ]);
  }
}
