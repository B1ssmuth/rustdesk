import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../date_time.dart';
import 'management_table.dart';
import 'maintenance_policy_dialog.dart';
import 'windows_admin.dart';
import 'windows_software_history.dart';

class DeviceMonitoring extends StatefulWidget {
  const DeviceMonitoring({
    super.key,
    required this.load,
    required this.text,
    this.programs = false,
    this.softwareAdmin,
    this.canRemoveSoftware = false,
    this.refreshPrograms,
  });

  final Future<dynamic> Function() load;
  final String Function(String, String) text;
  final bool programs;
  final WindowsAdmin? softwareAdmin;
  final bool canRemoveSoftware;
  final Future<void> Function()? refreshPrograms;

  @override
  State<DeviceMonitoring> createState() => _DeviceMonitoringState();
}

class _DeviceMonitoringState extends State<DeviceMonitoring> {
  late Future<dynamic> _snapshot = widget.load();
  String _search = '';
  String _sort = 'name';
  String _installer = 'all';
  Map? _lastSnapshot;
  bool _ascending = true;
  bool _removalBusy = false;
  bool _refreshingPrograms = false;
  String? _refreshNotice;
  String? _candidateJob;
  DateTime? _candidateExpiry;
  List<Map> _candidates = [];
  List<Map> _blocked = [];
  String? _removalNotice;

  @override
  void initState() {
    super.initState();
    if (widget.programs && widget.canRemoveSoftware) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _findRemovalOptions();
      });
    }
  }

  String t(String en, String ru) => widget.text(en, ru);
  String _value(Object? value) => value?.toString() ?? '—';

  String _size(Object? bytes) =>
      bytes is num ? '${(bytes / (1 << 30)).toStringAsFixed(1)} GiB' : '—';

  Widget _detail(String label, Object? value) => ListTile(
        dense: true,
        title: Text(label),
        subtitle: SelectableText(_value(value)),
      );

  Widget _usage(String title, String detail, double? value) => ListTile(
        dense: true,
        title: Text(title),
        subtitle: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(detail),
            if (value != null)
              LinearProgressIndicator(
                value: value.clamp(0, 1).toDouble(),
                semanticsLabel: title,
              ),
          ],
        ),
      );

  double? _fraction(Object? used, Object? total) =>
      used is num && total is num && total > 0 ? used / total : null;

  Widget _metrics(Map snapshot, Map metrics) {
    final metadata = snapshot['metadata'] as Map? ?? {};
    final cpu = metrics['cpu_percent'];
    final uptime = metrics['uptime_seconds'];
    return ListView(children: [
      _detail('CPU', metadata['cpu']),
      _usage(t('CPU usage', 'Загрузка CPU'), cpu == null ? '—' : '$cpu%',
          _fraction(cpu, 100)),
      _usage(
          t('RAM used / total', 'RAM занято / всего'),
          '${_size(metrics['ram_used_bytes'])} / ${_size(metadata['ram_bytes'])}',
          _fraction(metrics['ram_used_bytes'], metadata['ram_bytes'])),
      _detail(t('Windows version', 'Версия Windows'), metadata['os']),
      _detail(t('Manufacturer', 'Производитель'), metrics['manufacturer']),
      _detail(t('Model', 'Модель'), metadata['model']),
      _detail(t('Serial number', 'Серийный номер'), metrics['serial_number']),
      _detail(t('Graphics adapters', 'Видеокарты'),
          (metrics['gpus'] as List?)?.join(', ')),
      _detail('IP', (metadata['addresses'] as List?)?.join(', ')),
      _detail('MAC', (metrics['mac_addresses'] as List?)?.join(', ')),
      for (final nic
          in (metrics['network_interfaces'] as List? ?? []).whereType<Map>())
        _detail(
            nic['name'].toString(),
            [
              if (nic['up'] == true)
                t('Connected', 'Подключён')
              else
                t('Down', 'Отключён'),
              if (nic['mac'] != null) nic['mac'],
              ...(nic['addresses'] as List? ?? []),
            ].join(' · ')),
      _detail(
          t('YES Desk client', 'Клиент YES Desk'), metrics['client_version']),
      _detail(t('YES Desk agent', 'Агент YES Desk'), metadata['agent_version']),
      _detail(
          t('Uptime at sampling', 'Время работы на момент замера'),
          uptime is int
              ? Duration(seconds: uptime).toString().split('.').first
              : null),
      _detail(t('Last boot', 'Последняя загрузка'),
          formatYesDeskTime(metrics['booted_at'], seconds: true)),
      _detail(t('Last heartbeat', 'Последняя связь'),
          formatYesDeskTime(snapshot['last_heartbeat'], seconds: true)),
      for (final disk in (metrics['disks'] as List? ?? []).whereType<Map>())
        _disk(disk),
    ]);
  }

  Widget _disk(Map disk) {
    final total = disk['bytes'];
    final free = disk['free_bytes'];
    final used = total is num && free is num ? total - free : null;
    return _usage(
        disk['name'].toString(),
        t('Used / free / total', 'Занято / свободно / всего') +
            ' · ' +
            [_size(used), _size(free), _size(total)].join(' / '),
        _fraction(used, total));
  }

  Map<String, String> get _columns => {
        'name': t('Name', 'Название'),
        'version': t('Version', 'Версия'),
        'publisher': t('Publisher', 'Издатель'),
        'installed_on': t('Installation date', 'Дата установки'),
        'installer': t('Installer', 'Установщик'),
        'install_scope': t('Installation scope', 'Область установки'),
        'catalog': t('Catalog', 'Каталог'),
        'catalog_update': t('Available update', 'Доступное обновление'),
        'gpsi': t('Deployment', 'Развёртывание'),
        'estimated_bytes': t('Estimated size', 'Оценка размера'),
        'registry_view':
            t('Registry view (bit)', 'Разрядность по ветке реестра'),
      };

  Future<void> _export(List<Map> rows) async {
    String cell(Object? value) {
      final text = value?.toString() ?? '';
      final safe =
          RegExp(r'^\s*[=+\-@]|^[\t\r\n]').hasMatch(text) ? "'$text" : text;
      return '"${safe.replaceAll('"', '""')}"';
    }

    try {
      final path = await FilePicker.platform.saveFile(
        fileName: 'yesdesk-programs.csv',
        type: FileType.custom,
        allowedExtensions: ['csv'],
      );
      if (path == null) return;
      final lines = [
        [
          for (final column in _columns.entries)
            cell(column.key == 'estimated_bytes'
                ? t('Estimated size (bytes)', 'Оценка размера (байты)')
                : column.value),
        ].join(','),
        for (final row in rows)
          _columns.keys.map((key) => cell(row[key])).join(','),
      ];
      await File(path)
          .writeAsString('\uFEFF${lines.join('\r\n')}\r\n', flush: true);
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(
          content: Text(t('Could not export programs.',
              'Не удалось экспортировать программы.'))));
    }
  }

  Future<void> _findRemovalOptions({bool preserveNotice = false}) async {
    final admin = widget.softwareAdmin;
    if (admin == null || _removalBusy) return;
    setState(() {
      _removalBusy = true;
      _candidateJob = null;
      _candidates = [];
      _blocked = [];
      if (!preserveNotice) _removalNotice = null;
    });
    try {
      final result = await admin.read('software_candidates', '', () => mounted);
      final rows = windowsResultRows(result);
      if (!mounted) return;
      setState(() {
        _candidateJob = result['candidate_job'] as String?;
        _candidateExpiry = DateTime.now().add(const Duration(minutes: 8));
        _candidates = rows;
        _blocked = (result['blocked'] as List? ?? []).whereType<Map>().toList();
        if (rows.isEmpty && !preserveNotice) {
          _removalNotice = t(
              'The agent found no products it can safely uninstall.',
              'На рабочей станции нет разрешённых вариантов удаления.');
        }
      });
    } catch (error) {
      if (mounted) setState(() => _removalNotice = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _removalBusy = false);
    }
  }

  String _productCode(Map row) => (row['product_code'] as String? ?? '')
      .replaceAll(RegExp(r'[{}]'), '')
      .trim()
      .toLowerCase();

  bool _sameLabels(Map item, Map row) =>
      ['name', 'version', 'publisher'].every((key) =>
          (item[key]?.toString() ?? '').trim().toLowerCase() ==
          (row[key]?.toString() ?? '').trim().toLowerCase());

  Map? _removalOption(Map row) {
    if (row['package_name'] case final String package) {
      final matches = _candidates.where((candidate) =>
          candidate['kind'] == 'appx' &&
          candidate['user_sid'] == row['user_sid'] &&
          candidate['package_name'] == package);
      return matches.length == 1 ? matches.first : null;
    }
    if (row['user_sid'] != null && row['scope'] != 'operator') return null;
    final code = _productCode(row);
    final matches = _candidates.where((candidate) =>
        candidate['scope'] == row['scope'] &&
        (code.isNotEmpty
            ? candidate['kind'] == 'msi' && _productCode(candidate) == code
            : candidate['kind'] == 'exe' && _sameLabels(candidate, row)));
    return matches.length == 1 ? matches.first : null;
  }

  Map? _removalBlock(Map row) {
    final code = _productCode(row);
    return _blocked
        .where((item) =>
            item['scope'] == row['scope'] &&
            (_productCode(item).isNotEmpty
                ? _productCode(item) == code
                : _sameLabels(item, row)))
        .firstOrNull;
  }

  String _removalReason(Map row) {
    if (row['installer_type'] == 'appx') {
      return _candidateJob == null
          ? t('Removal availability has not been verified',
              'Доступность удаления не проверена')
          : t('Windows did not confirm a removable Store package for this operator. System, provisioned and managed packages are protected.',
              'Windows не подтвердила удаляемый пакет Store для этого оператора. Системные, предустановленные и управляемые пакеты защищены.');
    }
    if (row['user_sid'] != null && row['scope'] != 'operator') {
      return t(
          'This registration needs its owning Windows user and a verified uninstaller.',
          'Для этой установки нужны её пользователь Windows и проверенный деинсталлятор.');
    }
    final block = _removalBlock(row);
    return switch (block?['reason']) {
      'windows_policy' =>
        t('Managed by Windows policy', 'Управляется политикой Windows'),
      'protected' => t('Protected component', 'Защищённый компонент'),
      'removal_approval_required' => t(
          'An administrator must approve the exact uninstaller. ID: ${block?['approval_target'] ?? '—'}',
          'Нужно утвердить проверенный деинсталлятор. ID: ${block?['approval_target'] ?? '—'}'),
      'untrusted_registration' => t('Unsafe registry permissions',
          'Недоверенные права на запись в реестре'),
      'msi_identity' => t(
          'Windows Installer did not confirm the registered product',
          'Windows Installer не подтвердил регистрацию продукта'),
      'unverified_uninstaller_file' => t(
          'The uninstall file or its permissions could not be verified',
          'Не удалось проверить файл деинсталлятора или права доступа к нему'),
      'no_verified_uninstaller' => t('No verified silent uninstall method',
          'Нет проверенного способа тихого удаления'),
      _ => _candidateJob == null
          ? t('Removal availability has not been verified',
              'Доступность удаления не проверена')
          : t('The agent could not verify a unique, safe removal target',
              'Агент не подтвердил однозначную безопасную цель удаления'),
    };
  }

  Future<void> _approveRecipe(Map product, String fingerprint) async {
    final admin = widget.softwareAdmin;
    final job = _candidateJob;
    if (admin == null || job == null) return;
    try {
      final catalog = await admin.removalRecipes(0);
      if (!mounted) return;
      final scopes = (catalog['scopes'] as List).cast<Map>();
      final imageDigest = product['image_sha256'] as String?;
      var verifiedDigest = '';
      var dependency = '';
      var execution = '';
      int? selected;
      final policy = await showDialog<Map<String, dynamic>>(
        context: context,
        builder: (context) => StatefulBuilder(
          builder: (context, update) => AlertDialog(
            title: Text(
                t('Approve uninstall recipe', 'Утвердить рецепт удаления')),
            content: SizedBox(
              width: 520,
              child: SingleChildScrollView(
                child: Column(mainAxisSize: MainAxisSize.min, children: [
                  Text(
                      "${product['name']} · ${product['version']} · ${product['publisher'] ?? '—'}"),
                  const SizedBox(height: 8),
                  SelectableText(fingerprint),
                  if (imageDigest != null) ...[
                    SelectableText(
                        "${product['image_path']}\nSHA-256: $imageDigest"),
                    TextField(
                      onChanged: (value) => update(
                          () => verifiedDigest = value.trim().toLowerCase()),
                      decoration: InputDecoration(
                          labelText: t(
                        'Independently verified SHA-256',
                        'Независимо проверенный SHA-256',
                      )),
                    ),
                  ],
                  const SizedBox(height: 8),
                  Text(t(
                      'Review the recipe before approving it for the selected device or AD organizational unit.',
                      'Перед утверждением проверьте рецепт для выбранного устройства или подразделения AD.')),
                  DropdownButton<String>(
                    isExpanded: true,
                    value: execution,
                    items: [
                      DropdownMenuItem(
                          value: '',
                          child: Text(t('Existing execution policy',
                              'Действующая политика исполнения'))),
                      if (imageDigest != null) ...[
                        const DropdownMenuItem(
                            value: 'standalone-s',
                            child: Text('Standalone /S')),
                        const DropdownMenuItem(
                            value: 'inno-silent',
                            child: Text('Inno Setup /SILENT')),
                      ] else
                        DropdownMenuItem(
                            value: 'machine-msi-cache',
                            child: Text(t('Verified Windows Installer cache',
                                'Проверенный кеш Windows Installer'))),
                    ],
                    onChanged: (value) => update(() => execution = value ?? ''),
                  ),
                  if (execution == 'inno-silent' ||
                      execution == 'machine-msi-cache')
                    TextField(
                      onChanged: (value) =>
                          update(() => dependency = value.trim().toLowerCase()),
                      decoration: InputDecoration(
                          labelText: execution == 'inno-silent'
                              ? t('Verified uninstall log SHA-256 (.dat)',
                                  'Проверенный SHA-256 журнала удаления (.dat)')
                              : t('Verified local MSI cache SHA-256',
                                  'Проверенный SHA-256 локального кеша MSI')),
                    ),
                  DropdownButton<int>(
                    isExpanded: true,
                    value: selected,
                    hint: Text(t('Scope', 'Область применения')),
                    items: [
                      if (admin.deviceId != null)
                        DropdownMenuItem(
                            value: -1,
                            child: Text(
                                t('Current device', 'Текущее устройство'))),
                      for (var index = 0; index < scopes.length; index++)
                        DropdownMenuItem(
                          value: index,
                          child: Text(
                            "${(scopes[index]['ou_path'] as List).join(' / ')} · ${scopes[index]['device_count']}",
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                    ],
                    onChanged: (value) => update(() => selected = value),
                  ),
                ]),
              ),
            ),
            actions: [
              TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: Text(t('Cancel', 'Отмена'))),
              FilledButton(
                onPressed: selected == null ||
                        imageDigest != null && verifiedDigest != imageDigest ||
                        ((execution == 'inno-silent' ||
                                execution == 'machine-msi-cache') &&
                            !RegExp(r'^[a-f0-9]{64}$').hasMatch(dependency))
                    ? null
                    : () => Navigator.pop(context, <String, dynamic>{
                          if (selected == -1)
                            'device_id': admin.deviceId
                          else
                            'ou_path': scopes[selected!]['ou_path'],
                          if (imageDigest != null)
                            'verified_sha256': verifiedDigest,
                          if (execution.isNotEmpty) 'execution': execution,
                          if (execution == 'inno-silent' ||
                              execution == 'machine-msi-cache')
                            'dependency_sha256': dependency,
                        }),
                child: Text(t('Approve', 'Утвердить')),
              ),
            ],
          ),
        ),
      );
      if (policy == null || !mounted) return;
      await admin.approveRemovalRecipe(job, fingerprint, policy);
      if (!mounted) return;
      setState(() => _removalNotice =
          t('Uninstall recipe approved.', 'Рецепт удаления утверждён.'));
      await _findRemovalOptions(preserveNotice: true);
    } catch (error) {
      if (mounted) setState(() => _removalNotice = windowsAdminError(error, t));
    }
  }

  Future<void> _manageRecipes() async {
    final admin = widget.softwareAdmin;
    if (admin == null) return;
    var offset = 0;
    try {
      while (mounted) {
        final catalog = await admin.removalRecipes(offset);
        if (!mounted) return;
        final rows = (catalog['rows'] as List).cast<Map>();
        final selected = await showDialog<String>(
          context: context,
          builder: (context) => AlertDialog(
            title: Text(t(
                'Approved uninstall recipes', 'Утверждённые рецепты удаления')),
            content: SizedBox(
              width: 620,
              height: 360,
              child: rows.isEmpty
                  ? Center(
                      child: Text(t(
                          'No approved recipes', 'Нет утверждённых рецептов')))
                  : ListView(
                      children: [
                        for (final row in rows)
                          ListTile(
                            title: Text("${row['name']} · ${row['version']}"),
                            subtitle: Text(
                                "${maintenanceScopeLabel(row)} · ${row['approved_by']} · ${maintenanceTime(row['created_at'])}\n"
                                "${row['fingerprint']}${maintenanceRevocation(row, t)}"),
                            trailing: row['revoked_at'] != null
                                ? null
                                : TextButton(
                                    onPressed: () =>
                                        Navigator.pop(context, row['id']),
                                    child: Text(t('Revoke', 'Отозвать')),
                                  ),
                          ),
                      ],
                    ),
            ),
            actions: [
              if (offset > 0)
                TextButton(
                    onPressed: () => Navigator.pop(context, 'previous'),
                    child: Text(t('Previous', 'Назад'))),
              if (catalog['has_next'] == true)
                TextButton(
                    onPressed: () => Navigator.pop(context, 'next'),
                    child: Text(t('Next', 'Далее'))),
              TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: Text(t('Close', 'Закрыть'))),
            ],
          ),
        );
        if (!mounted || selected == null) return;
        if (selected == 'next' || selected == 'previous') {
          offset += selected == 'next' ? 100 : -100;
          continue;
        }
        final recipe = rows.firstWhere((row) => row['id'] == selected);
        final revoke = await showDialog<bool>(
          context: context,
          builder: (context) => AlertDialog(
            title: Text(
                t('Revoke uninstall recipe?', 'Отозвать рецепт удаления?')),
            content:
                Text("${recipe['name']} · ${maintenanceScopeLabel(recipe)}"),
            actions: [
              TextButton(
                  onPressed: () => Navigator.pop(context, false),
                  child: Text(t('Cancel', 'Отмена'))),
              FilledButton(
                  onPressed: () => Navigator.pop(context, true),
                  child: Text(t('Revoke', 'Отозвать'))),
            ],
          ),
        );
        if (revoke == true) {
          await admin.revokeRemovalRecipe(selected);
          if (!mounted) return;
          await _findRemovalOptions();
        }
      }
    } catch (error) {
      if (mounted) setState(() => _removalNotice = windowsAdminError(error, t));
    }
  }

  Future<void> _remove(Map product, {bool maintenance = false}) async {
    final admin = widget.softwareAdmin;
    if (admin == null || _removalBusy) return;
    if (_candidateExpiry?.isAfter(DateTime.now()) != true) {
      await _findRemovalOptions();
      if (!mounted) return;
      final refreshed = _removalOption(product);
      if (refreshed == null ||
          maintenance && refreshed['maintenance'] != true) {
        setState(() => _removalNotice = _removalReason(product));
        return;
      }
      product = refreshed;
    }
    final job = _candidateJob;
    if (job == null) return;
    final decision = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(maintenance
            ? t('Uninstall via device maintenance',
                'Удалить через обслуживание устройства')
            : t('Uninstall program', 'Удалить программу')),
        content: Text('${product['name']} · ${product['version']}\n'
            '${t('Windows may require a restart.', 'Windows может потребовать перезагрузку.')}'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(t('Cancel', 'Отмена')),
          ),
          if (!maintenance &&
              product['scope'] == null &&
              (product['kind'] == 'msi' || product['image_sha256'] != null))
            TextButton(
              onPressed: () => Navigator.pop(context, 'approve'),
              child: Text(t('Approve recipe for an AD unit',
                  'Утвердить рецепт для подразделения AD')),
            ),
          if (!maintenance && product['maintenance'] == true)
            TextButton(
              onPressed: () => Navigator.pop(context, 'maintenance'),
              child: Text(t('Uninstall via device maintenance',
                  'Удалить через обслуживание устройства')),
            ),
          FilledButton(
            onPressed: () => Navigator.pop(context, 'remove'),
            child: Text(t('Uninstall', 'Удалить')),
          ),
        ],
      ),
    );
    if (!mounted || decision == null || _removalBusy) return;
    if (decision == 'approve') {
      await _approveRecipe(product, product['target'] as String);
      return;
    }
    if (decision == 'maintenance') {
      await _remove(product, maintenance: true);
      return;
    }
    setState(() {
      _removalBusy = true;
      _candidateJob = null;
      _candidates = [];
      _blocked = [];
      _removalNotice = null;
    });
    try {
      final args = <String, dynamic>{
        'candidate_job': job,
        'target': product['target'],
      };
      final result = maintenance
          ? await admin.runMaintenance('software_remove', args)
          : await admin.run('software_remove', '', args);
      if (!mounted) return;
      setState(() {
        _removalNotice =
            product['scope'] == 'operator' && result['state'] == 'completed'
                ? t('Removal confirmed by Windows Installer',
                    'Удаление подтверждено Windows Installer')
                : softwareRemovalOutcome(result['state'], result, t);
        _snapshot = widget.load();
      });
    } catch (error) {
      if (mounted) setState(() => _removalNotice = windowsAdminError(error, t));
    } finally {
      if (mounted) {
        setState(() => _removalBusy = false);
        await _findRemovalOptions(preserveNotice: true);
      }
    }
  }

  Future<void> _refreshPrograms() async {
    if (_refreshingPrograms) return;
    final previous =
        (_lastSnapshot?['metrics'] as Map?)?['software_received_at'];
    setState(() {
      _refreshingPrograms = true;
      _refreshNotice = null;
    });
    try {
      await widget.refreshPrograms?.call();
      for (var attempt = 0; attempt < 20 && mounted; attempt++) {
        final next = await widget.load() as Map;
        if (!mounted) return;
        final observed = (next['metrics'] as Map?)?['software_received_at'];
        if (widget.refreshPrograms == null ||
            observed != null && observed != previous) {
          setState(() => _snapshot = Future.value(next));
          if (widget.canRemoveSoftware) await _findRemovalOptions();
          return;
        }
        await Future<void>.delayed(const Duration(seconds: 3));
      }
      if (mounted)
        setState(() => _refreshNotice = t(
            'The agent has not reported a fresh list yet.',
            'Агент пока не передал обновлённый список программ.'));
    } catch (error) {
      if (mounted) setState(() => _refreshNotice = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _refreshingPrograms = false);
    }
  }

  void _removalHistory(WindowsAdmin admin) => showDialog<void>(
        context: context,
        builder: (_) => WindowsSoftwareHistory(admin: admin, text: t),
      );

  bool _samePersonalRegistration(Map first, Map second) =>
      first['user_sid'] != null &&
      first['user_sid'] == second['user_sid'] &&
      (_productCode(first).isNotEmpty &&
              _productCode(first) == _productCode(second) ||
          first['package_name'] != null &&
              first['package_name'] == second['package_name']);

  Widget _programs(Map metrics) {
    final programs = metrics['programs'] as List?;
    final additional = metrics['additional_programs'] as List?;
    final personal = [
      for (final item in [..._candidates, ..._blocked])
        if (item['scope'] == 'operator') item,
    ];
    if (programs == null && additional == null && personal.isEmpty) {
      return Center(
          child: Text(
              t('No software inventory.', 'Нет данных об установленном ПО.')));
    }
    final rows = [
      ...?programs,
      for (final item in (additional ?? const []).whereType<Map>())
        {
          ...item,
          if (personal.any((own) => _samePersonalRegistration(own, item)))
            'scope': 'operator',
        },
      for (final own in personal)
        if (!(additional ?? const [])
            .whereType<Map>()
            .any((item) => _samePersonalRegistration(own, item)))
          own,
    ]
        .whereType<Map>()
        .map((entry) => {
              ...entry,
              'install_scope':
                  entry['scope'] == 'operator' || entry['user_sid'] != null
                      ? [t('Per user', 'Для пользователя'), entry['user_sid']]
                          .whereType<String>()
                          .join(' · ')
                      : t('All users', 'Для всех пользователей'),
              'catalog': entry['in_catalog'] == true
                  ? t('In catalog', 'В каталоге')
                  : null,
              'gpsi': entry['gpsi_history'] == true
                  ? t('GPSI history', 'История GPSI')
                  : null,
              'installer':
                  (entry['installer_type'] == 'appx' || entry['kind'] == 'appx')
                      ? 'MSIX / AppX'
                      : entry['product_code'] != null
                          ? 'MSI'
                          : entry['installer_type'] == 'exe' ||
                                  _removalOption(entry)?['kind'] == 'exe'
                              ? 'EXE'
                              : '—',
            })
        .where((entry) {
      if (_installer != 'all' && entry['installer'] != _installer) return false;
      return entry.values.any((value) =>
          value?.toString().toLowerCase().contains(_search) ?? false);
    }).toList()
      ..sort((a, b) {
        final left = a[_sort];
        final right = b[_sort];
        final comparison = left is num && right is num
            ? left.compareTo(right)
            : _value(left).toLowerCase().compareTo(_value(right).toLowerCase());
        return _ascending ? comparison : -comparison;
      });
    return Column(children: [
      if (widget.softwareAdmin case final WindowsAdmin admin)
        Wrap(spacing: 8, children: [
          TextButton(
            onPressed: () => _removalHistory(admin),
            child:
                Text(t('Software operation history', 'История операций с ПО')),
          ),
        ]),
      if (metrics['additional_programs_status'] == 'failed')
        Text(t('The AppX and user inventory could not be refreshed.',
            'Не удалось обновить список AppX и пользовательских установок.')),
      if (metrics['programs_truncated'] == true ||
          metrics['additional_programs_truncated'] == true)
        Text(t('The agent returned a partial inventory.',
            'Агент передал неполный список программ.')),
      TextField(
        decoration:
            InputDecoration(labelText: t('Search programs', 'Поиск программ')),
        onChanged: (value) =>
            setState(() => _search = value.trim().toLowerCase()),
      ),
      Wrap(crossAxisAlignment: WrapCrossAlignment.center, children: [
        DropdownButton<String>(
          value: _installer,
          items: [
            DropdownMenuItem(
                value: 'all',
                child: Text(t('All installers', 'Все установщики'))),
            const DropdownMenuItem(value: 'MSI', child: Text('MSI')),
            const DropdownMenuItem(value: 'EXE', child: Text('EXE')),
            const DropdownMenuItem(
                value: 'MSIX / AppX', child: Text('MSIX / AppX')),
            DropdownMenuItem(
                value: '—',
                child: Text(t('Unknown installer', 'Тип неизвестен'))),
          ],
          onChanged: (value) => setState(() => _installer = value!),
        ),
        DropdownButton<String>(
          value: _sort,
          items: [
            for (final column in _columns.entries)
              DropdownMenuItem(value: column.key, child: Text(column.value)),
          ],
          onChanged: (value) {
            if (value != null) setState(() => _sort = value);
          },
        ),
        IconButton(
          tooltip: t('Reverse sort order', 'Обратить порядок сортировки'),
          icon: Icon(_ascending ? Icons.arrow_upward : Icons.arrow_downward),
          onPressed: () => setState(() => _ascending = !_ascending),
        ),
        TextButton(
          onPressed: rows.isEmpty ? null : () => _export(rows),
          child: Text(t('Export CSV', 'Экспорт CSV')),
        ),
      ]),
      if (widget.canRemoveSoftware)
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: Wrap(children: [
            TextButton.icon(
              onPressed: _removalBusy ? null : _manageRecipes,
              icon: const Icon(Icons.rule),
              label: Text(t('Uninstall recipes', 'Рецепты удаления')),
            ),
            if (widget.softwareAdmin case final WindowsAdmin admin)
              TextButton.icon(
                onPressed: () async {
                  await showDialog<void>(
                    context: context,
                    builder: (_) =>
                        MaintenancePolicyDialog(admin: admin, text: t),
                  );
                },
                icon: const Icon(Icons.admin_panel_settings_outlined),
                label: Text(t('Maintenance policies', 'Политики обслуживания')),
              ),
          ]),
        ),
      if (_removalBusy) const LinearProgressIndicator(),
      if (_removalNotice != null) Text(_removalNotice!),
      Expanded(
        child: ManagementTable(
          headings: _columns.values.toList(),
          rowCount: rows.length,
          leadingAction: true,
          action: !widget.canRemoveSoftware
              ? null
              : (index) {
                  final product = _removalOption(rows[index]);
                  if (_removalBusy) return const SizedBox.shrink();
                  final block = _removalBlock(rows[index]);
                  final approval = block?['approval_target'];
                  if (product == null &&
                      block?['image_sha256'] != null &&
                      approval is String) {
                    return IconButton(
                      tooltip: _removalReason(rows[index]),
                      icon: const Icon(Icons.fact_check_outlined),
                      onPressed: () => _approveRecipe(block!, approval),
                    );
                  }
                  return product == null
                      ? Tooltip(
                          message: _removalReason(rows[index]),
                          child: const Icon(Icons.info_outline))
                      : IconButton.filledTonal(
                          tooltip: t('Uninstall', 'Удалить'),
                          onPressed: () => _remove(product),
                          icon: const Icon(Icons.delete_outline),
                        );
                },
          cells: (index) => [
            for (final key in _columns.keys)
              if (key == 'estimated_bytes' && rows[index][key] is num)
                '${((rows[index][key] as num) / (1 << 20)).toStringAsFixed(1)} MiB'
              else
                _value(rows[index][key]),
          ],
        ),
      ),
    ]);
  }

  @override
  Widget build(BuildContext context) => FutureBuilder<dynamic>(
        future: _snapshot,
        builder: (_, state) {
          if (state.hasData) _lastSnapshot = state.data as Map;
          final snapshot = _lastSnapshot;
          final metrics = snapshot?['metrics'] as Map?;
          return Column(children: [
            ListTile(
              dense: true,
              title: Text(state.hasError
                  ? snapshot == null
                      ? t('Could not load data', 'Не удалось загрузить данные')
                      : t('Refresh failed. Showing previous data.',
                          'Обновление не удалось. Показаны предыдущие данные.')
                  : metrics == null
                      ? t('No agent measurements', 'Нет замеров агента')
                      : snapshot?['fresh'] == true
                          ? t('Agent measurements', 'Замеры агента')
                          : t('Last known data', 'Последние известные данные')),
              subtitle: metrics == null
                  ? null
                  : Text(formatYesDeskTime(
                      widget.programs
                          ? metrics['software_received_at']
                          : snapshot?['received_at'],
                      seconds: true)),
              trailing: widget.programs
                  ? FilledButton.tonalIcon(
                      onPressed: _refreshingPrograms ? null : _refreshPrograms,
                      icon: const Icon(Icons.refresh),
                      label: Text(
                          t('Refresh programs', 'Обновить список программ')))
                  : IconButton(
                      tooltip: t('Refresh', 'Обновить'),
                      icon: const Icon(Icons.refresh),
                      onPressed:
                          state.connectionState == ConnectionState.waiting
                              ? null
                              : () => setState(() => _snapshot = widget.load()),
                    ),
            ),
            if (_refreshNotice != null) Text(_refreshNotice!),
            if (_refreshingPrograms ||
                state.connectionState == ConnectionState.waiting)
              const LinearProgressIndicator(),
            if (snapshot != null)
              Expanded(
                  child: widget.programs
                      ? _programs(metrics ?? {})
                      : _metrics(snapshot, metrics ?? {})),
          ]);
        },
      );
}
