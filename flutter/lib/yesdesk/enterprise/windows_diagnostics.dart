import 'package:flutter/material.dart';

import '../date_time.dart';
import 'corporate_session.dart';
import 'windows_admin.dart';

class WindowsDiagnostics extends StatefulWidget {
  const WindowsDiagnostics({
    super.key,
    required this.admin,
    required this.text,
    required this.active,
    this.sessionsOnly = false,
  });

  final WindowsAdmin admin;
  final String Function(String, String) text;
  final bool active;
  final bool sessionsOnly;

  @override
  State<WindowsDiagnostics> createState() => _WindowsDiagnosticsState();
}

class _WindowsDiagnosticsState extends State<WindowsDiagnostics> {
  late String _category = widget.sessionsOnly ? 'sessions' : 'hardware';

  @override
  void didUpdateWidget(covariant WindowsDiagnostics oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.sessionsOnly &&
        widget.active &&
        !oldWidget.active &&
        !_results.containsKey('sessions')) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _load();
      });
    }
  }

  @override
  void initState() {
    super.initState();
    if (widget.sessionsOnly && widget.active) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _load();
      });
    }
  }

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
        'MSStorageDriver_FailurePredictStatus':
            t('SMART status', 'Состояние SMART'),
        'secure_boot': 'Secure Boot',
        'windows_session': t('Windows session', 'Сеанс Windows'),
        'update_status': t('Update status', 'Состояние обновлений'),
        'update_success':
            t('Last successful update', 'Последнее успешное обновление'),
        'update_error': t('Update failure', 'Ошибка обновления'),
        'Win32_PrintJob': t('Print job', 'Задание печати'),
        'Win32_Printer': t('Printer', 'Принтер'),
      };

  Map<String, String> get _fields => {
        'Manufacturer': t("Manufacturer", "Производитель"),
        'Model': t("Model", "Модель"),
        'TotalPhysicalMemory': t("Installed memory", "Установленная память"),
        'Domain': t("Domain or workgroup", "Домен или рабочая группа"),
        'PartOfDomain': t("Domain member", "Участник домена"),
        'SMBIOSBIOSVersion': t("BIOS version", "Версия BIOS"),
        'SerialNumber': t("Serial number", "Серийный номер"),
        'Product': t("Product", "Плата"),
        'Name': t("Name", "Название"),
        'MaxClockSpeed': t("Maximum clock", "Максимальная частота"),
        'CurrentClockSpeed': t("Current clock", "Текущая частота"),
        'NumberOfCores': t("Cores", "Ядра"),
        'NumberOfLogicalProcessors': t("Threads", "Потоки"),
        'DeviceLocator': t("Slot", "Слот"),
        'Capacity': t("Capacity", "Объём"),
        'Speed': t("Speed", "Скорость"),
        'DriverVersion': t("Driver version", "Версия драйвера"),
        'Caption': t("Edition", "Редакция"),
        'Version': t("Version", "Версия"),
        'BuildNumber': t("Build", "Сборка"),
        'LastBootUpTime': t("Last boot", "Последняя загрузка"),
        'UptimeSeconds': t("Uptime", "Время работы"),
        'SpecVersion': t("Specification", "Спецификация"),
        'IsEnabled_InitialValue': t("Enabled", "Включён"),
        'IsActivated_InitialValue': t("Activated", "Активирован"),
        'DriveLetter': t("Drive", "Диск"),
        'ProtectionStatus': t("Protection", "Защита"),
        'LicenseStatus': t("Activation", "Активация"),
        'Enabled': t("Enabled", "Включено"),
        'MACAddress': t("MAC address", "MAC-адрес"),
        'NetConnectionStatus': t("Connection", "Подключение"),
        'Description': t("Description", "Описание"),
        'IPAddress': t("IP addresses", "IP-адреса"),
        'IPSubnet': t("Subnet masks", "Маски подсети"),
        'DefaultIPGateway': t("Gateways", "Шлюзы"),
        'DNSServerSearchOrder': t("DNS servers", "Серверы DNS"),
        'DHCPEnabled': t("DHCP", "DHCP"),
        'DestinationPrefix': t("Destination", "Назначение"),
        'NextHop': t("Next hop", "Следующий узел"),
        'InterfaceIndex': t("Interface index", "Индекс интерфейса"),
        'RouteMetric': t("Metric", "Метрика"),
        'AddressFamily': t("IP version", "Версия IP"),
        'LocalAddress': t("Local address", "Локальный адрес"),
        'LocalPort': t("Local port", "Локальный порт"),
        'RemoteAddress': t("Remote address", "Удалённый адрес"),
        'RemotePort': t("Remote port", "Удалённый порт"),
        'State': t("TCP state", "Состояние TCP"),
        'OwningProcess': t("Process ID", "PID процесса"),
        'ProcessName': t("Process", "Процесс"),
        'MediaType': t("Media", "Тип накопителя"),
        'BusType': t("Bus", "Шина"),
        'InterfaceType': t("Interface", "Интерфейс"),
        'Size': t("Total size", "Общий объём"),
        'FreeSpace': t("Free space", "Свободное место"),
        'UsedSpace': t("Used space", "Занято"),
        'Status': t("Status", "Состояние"),
        'DeviceID': t("Drive", "Диск"),
        'VolumeName': t("Label", "Метка тома"),
        'FileSystem': t("File system", "Файловая система"),
        'FriendlyName': t("Model", "Модель"),
        'HealthStatus': t("Health", "Состояние накопителя"),
        'InstanceName':
            t('Storage controller instance', 'Экземпляр контроллера'),
        'PredictFailure': t('Failure predicted', 'Прогнозируется отказ'),
        'Reason': t('Controller reason code', 'Код причины контроллера'),
        'Temperature': t("Temperature", "Температура"),
        'PowerOnHours': t("Power-on hours", "Наработка"),
        'Wear': t("Reported wear", "Износ"),
        'RemainingEndurance': t("Remaining endurance", "Остаточный ресурс"),
        'ReadErrorsTotal': t("Read errors", "Ошибки чтения"),
        'WriteErrorsTotal': t("Write errors", "Ошибки записи"),
        'ReadErrorsUncorrected':
            t("Uncorrected read errors", "Неисправленные ошибки чтения"),
        'WriteErrorsUncorrected':
            t("Uncorrected write errors", "Неисправленные ошибки записи"),
        'HotFixID': t("Update ID", "Номер обновления"),
        'InstalledOn': t("Installed on", "Дата установки"),
        'RebootPending': t("Restart required", "Нужна перезагрузка"),
        'ServiceStatus': t("Service state", "Состояние службы"),
        'time_created': t("Time", "Время"),
        'id': t("Event ID", "Код события"),
        'DriverName': t("Driver", "Драйвер"),
        'PortName': t("Port", "Порт"),
        'PrinterStatus': t("Printer state", "Состояние принтера"),
        'WorkOffline': t("Offline mode", "Автономный режим"),
        'QueueCount': t("Jobs in queue", "Задания в очереди"),
        'DefaultForActiveUser':
            t("Active user's default printer", "Принтер по умолчанию"),
        'name': t("Printer", "Принтер"),
        'job_id': t("Job ID", "Номер задания"),
        'status': t("State", "Состояние"),
        'submitted': t("Submitted", "Отправлено"),
        'session_id': t("Session ID", "Номер сеанса"),
        'username': t("User", "Пользователь"),
        'transport': t("Connection type", "Тип подключения"),
        'state': t("State", "Состояние"),
        'logon_at': t("Signed in", "Вход"),
        'last_input_at': t("Last activity", "Последняя активность"),
      };

  String _value(String key, Object? value, String source) {
    final raw = value?.toString() ?? '';
    final number = int.tryParse(raw);
    final missing = t('No data', 'Нет данных');
    if (raw.isEmpty) return missing;
    if (const {
      'last_input_at',
      'logon_at',
      'time_created',
      'LastBootUpTime',
      'submitted'
    }.contains(key)) {
      return yesDeskLocalTime(value) == null
          ? missing
          : formatYesDeskTime(value);
    }
    if (key == 'UptimeSeconds' && number != null) {
      return formatYesDeskDuration(Duration(seconds: number),
          russian: t('en', 'ru') == 'ru');
    }
    if (const {
          'Size',
          'FreeSpace',
          'UsedSpace',
          'Capacity',
          'TotalPhysicalMemory'
        }.contains(key) &&
        number != null) {
      const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
      const ruUnits = ['Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ'];
      var amount = number.toDouble();
      var unit = 0;
      while (amount >= 1024 && unit < units.length - 1) {
        amount /= 1024;
        unit++;
      }
      return '${amount.toStringAsFixed(unit == 0 ? 0 : 1)} ${t(units[unit], ruUnits[unit])}';
    }
    if (key == 'Speed' && source == 'Win32_NetworkAdapter' && number != null) {
      return '${(number / 1000000).toStringAsFixed(number % 1000000 == 0 ? 0 : 2)} ${t('Mbit/s', 'Мбит/с')}';
    }
    if (const {'MaxClockSpeed', 'CurrentClockSpeed', 'Speed'}.contains(key) &&
        number != null) return '$number ${t('MHz', 'МГц')}';
    if (key == 'Temperature') return number == null ? missing : '$number °C';
    if (key == 'PowerOnHours')
      return number == null ? missing : '$number ${t('h', 'ч')}';
    if (key == 'Wear' || key == 'RemainingEndurance') {
      return number != null && number >= 0 && number <= 100
          ? '$number%'
          : missing;
    }
    if (raw.toLowerCase() == 'true' ||
        raw.toLowerCase() == 'false' ||
        key == 'Enabled' && (raw == '1' || raw == '0')) {
      return raw.toLowerCase() == 'true' || raw == '1'
          ? t('Yes', 'Да')
          : t('No', 'Нет');
    }
    final status = switch ((key, raw)) {
      ('MediaType', '3') => 'HDD',
      ('MediaType', '4') => 'SSD',
      ('MediaType', '5') => 'SCM',
      ('BusType', '17') => 'NVMe',
      ('BusType', '11') => 'SATA',
      ('BusType', '10') => 'SAS',
      ('BusType', '7') => 'USB',
      ('HealthStatus', '0') || ('Status', 'OK') => t('Healthy', 'Исправен'),
      ('HealthStatus', '1') ||
      ('Status', 'Pred Fail') =>
        t('Warning', 'Предупреждение'),
      ('HealthStatus', '2') ||
      ('Status', 'Error') =>
        t('Unhealthy', 'Неисправен'),
      ('ProtectionStatus', '0') => t('Off', 'Выключена'),
      ('ProtectionStatus', '1') => t('On', 'Включена'),
      ('LicenseStatus', '1') => t('Activated', 'Активирована'),
      ('LicenseStatus', '0') => t('Unlicensed', 'Не лицензирована'),
      ('LicenseStatus', '5') => t('Non-genuine', 'Не подлинная'),
      ('LicenseStatus', '2' || '3' || '4' || '6') =>
        t('Grace period', 'Льготный период'),
      ('NetConnectionStatus', '2') => t('Connected', 'Подключено'),
      ('NetConnectionStatus', '0' || '7') => t('Disconnected', 'Отключено'),
      ('PrinterStatus', '3') => t('Idle', 'Ожидание'),
      ('PrinterStatus', '4') => t('Printing', 'Печать'),
      ('PrinterStatus', '5') => t('Warming up', 'Подготовка'),
      ('PrinterStatus', '6') => t('Stopped', 'Остановлен'),
      ('PrinterStatus', '7') => t('Offline', 'Недоступен'),
      ('ServiceStatus', 'Running') => t('Running', 'Работает'),
      ('ServiceStatus', 'Stopped') => t('Stopped', 'Остановлена'),
      ('AddressFamily', '2') => 'IPv4',
      ('AddressFamily', '23') => 'IPv6',
      ('State', '2') => t('Listening', 'Прослушивание'),
      ('State', '5') => t('Established', 'Установлено'),
      ('State', '1' || '12') => t('Closed', 'Закрыто'),
      ('State', '3' || '4') => t('Connecting', 'Установка соединения'),
      ('State', '6' || '7' || '8' || '9' || '10' || '11') =>
        t('Closing', 'Завершение соединения'),
      ('state', 'active') => t('Active', 'Активен'),
      ('state', 'locked') => t('Locked', 'Заблокирован'),
      ('state', 'disconnected') => t('Disconnected', 'Отключён'),
      ('transport', 'rdp') => 'RDP',
      ('transport', 'console') => t('Console', 'Консоль'),
      _ => null,
    };
    if (status != null) return status;
    if (number != null &&
        const {
          'MediaType',
          'BusType',
          'HealthStatus',
          'ProtectionStatus',
          'LicenseStatus',
          'AddressFamily',
          'NetConnectionStatus',
          'PrinterStatus',
          'State'
        }.contains(key)) return t('Unknown', 'Неизвестно');
    return raw;
  }

  Widget _memoryTable(List<Map> rows) {
    const keys = ['DeviceLocator', 'Manufacturer', 'Capacity', 'Speed'];
    return Card(
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: DataTable(
          columns: [
            for (final key in keys) DataColumn(label: Text(_fields[key]!)),
          ],
          rows: [
            for (final row in rows)
              DataRow(cells: [
                for (final key in keys)
                  DataCell(Text(_value(key, (row['values'] as Map?)?[key],
                      'Win32_PhysicalMemory'))),
              ]),
          ],
        ),
      ),
    );
  }

  Widget _row(Map row) {
    final values = Map.of(row['values'] as Map? ?? {});
    final source = row['source']?.toString() ?? '';
    final labels = _fields;
    final size = int.tryParse(values['Size']?.toString() ?? '');
    final free = int.tryParse(values['FreeSpace']?.toString() ?? '');
    final usage = size != null && size > 0 && free != null
        ? (1 - free / size).clamp(0.0, 1.0).toDouble()
        : null;
    if (usage != null && free! <= size!) values['UsedSpace'] = size - free;
    final actions = row['target'] == null
        ? const <String>[]
        : row['source'] == 'Win32_PrintJob'
            ? const ['print_cancel']
            : (row['actions'] as List? ?? []).whereType<String>().toList();
    return Card(
      margin: const EdgeInsets.symmetric(vertical: 4, horizontal: 12),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(
              _sources[row['source']] ??
                  t('Windows information', 'Сведения Windows'),
              style: Theme.of(context).textTheme.titleSmall),
          for (final entry in values.entries)
            if (labels.containsKey(entry.key))
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: SelectableText(
                  '${labels[entry.key]} · ${_value(entry.key.toString(), entry.value, source)}',
                ),
              ),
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
      ),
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
    };
    final result = _results[_category];
    final error = _errors[_category];
    final rows = result == null ? <Map>[] : windowsResultRows(result.$2);
    final memory =
        rows.where((row) => row['source'] == 'Win32_PhysicalMemory').toList();
    final cards =
        rows.where((row) => row['source'] != 'Win32_PhysicalMemory').toList();
    return Column(children: [
      Wrap(
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 8,
          children: [
            if (!widget.sessionsOnly)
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
      if (_category == 'network')
        Text(t('Ping and DNS run from the selected remote computer.',
            'Ping и DNS выполняются с выбранного удалённого компьютера.')),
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
          itemCount: cards.length + (memory.isEmpty ? 0 : 1),
          itemBuilder: (_, i) =>
              i < cards.length ? _row(cards[i]) : _memoryTable(memory),
        ),
      ),
    ]);
  }
}
