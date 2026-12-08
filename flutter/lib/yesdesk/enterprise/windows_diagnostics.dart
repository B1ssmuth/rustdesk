import 'package:flutter/material.dart';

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

  String t(String en, String ru) => widget.text(en, ru);

  Future<void> _load() async {
    if (_busy || !widget.active) return;
    final category = _category;
    setState(() => _busy = true);
    try {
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
              onChanged:
                  _busy ? null : (value) => setState(() => _category = value!),
            ),
            IconButton(
              onPressed: _busy || !widget.active ? null : _load,
              icon: const Icon(Icons.refresh),
              tooltip: t('Get data', 'Получить данные'),
            ),
          ]),
      if (_busy) const LinearProgressIndicator(),
      if (result != null) Text(windowsUpdatedAt(result.$1, t)),
      if (result != null && error != null)
        Text(t('Showing previous data', 'Показаны данные предыдущего запроса')),
      if (error != null) Text(error),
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
