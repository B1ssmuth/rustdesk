import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../date_time.dart';
import 'program_table.dart';
import 'workspace_ui.dart';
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
    this.canManageMaintenance = true,
    this.refreshPrograms,
    this.administrationOnly = false,
  });

  final Future<dynamic> Function() load;
  final String Function(String, String) text;
  final bool programs;
  final bool administrationOnly;
  final WindowsAdmin? softwareAdmin;
  final bool canRemoveSoftware;
  final bool canManageMaintenance;
  final Future<void> Function()? refreshPrograms;

  @override
  State<DeviceMonitoring> createState() => _DeviceMonitoringState();
}

class _DeviceMonitoringState extends State<DeviceMonitoring> {
  late Future<dynamic> _snapshot = widget.load();
  String _search = '';
  String _sort = 'name';
  String _installer = 'all';
  String _scope = 'all';
  String _availability = 'all';
  bool _showSystem = false;
  bool _confirmingRemoval = false;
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
        'install_scope': t('Installed for', 'Установлено для'),
        'catalog': t('Catalog', 'Каталог'),
        'catalog_update': t('Available update', 'Доступное обновление'),
        'gpsi': t('Deployment', 'Развёртывание'),
        'estimated_bytes': t('Estimated size', 'Оценка размера'),
        'registry_view':
            t('Registry view (bit)', 'Разрядность по ветке реестра'),
      };

  static const _columnKey = 'yesdesk-program-columns';
  static const _defaults = {
    'version',
    'publisher',
    'installed_on',
    'installer',
    'estimated_bytes'
  };
  late Set<String> _visibleColumns = _readColumns();

  Set<String> _readColumns() {
    final stored = WorkspaceUi.read(_columnKey);
    return stored.isEmpty
        ? {..._defaults}
        : stored.split(',').where(_columns.containsKey).toSet();
  }

  Future<void> _chooseColumns() async {
    final selection = {..._visibleColumns};
    final saved = await showDialog<bool>(
        context: context,
        builder: (context) => StatefulBuilder(
            builder: (context, update) => AlertDialog(
                    title: Text(t('Columns', 'Столбцы')),
                    content: SizedBox(
                        width: 350,
                        child: SingleChildScrollView(
                            child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                              for (final entry in _columns.entries.skip(1))
                                CheckboxListTile(
                                    dense: true,
                                    title: Text(entry.value),
                                    value: selection.contains(entry.key),
                                    onChanged: (checked) => update(() {
                                          if (checked == true) {
                                            selection.add(entry.key);
                                          } else {
                                            selection.remove(entry.key);
                                          }
                                        })),
                            ]))),
                    actions: [
                      TextButton(
                          onPressed: () => update(() {
                                selection
                                  ..clear()
                                  ..addAll(_defaults);
                              }),
                          child: Text(t('Reset', 'Сбросить'))),
                      TextButton(
                          onPressed: () => Navigator.pop(context),
                          child: Text(t('Cancel', 'Отмена'))),
                      FilledButton(
                          onPressed: () => Navigator.pop(context, true),
                          child: Text(t('Apply', 'Применить'))),
                    ])));
    if (!mounted || saved != true) return;
    WorkspaceUi.write(_columnKey, {'name', ...selection}.join(','));
    setState(() => _visibleColumns = selection);
  }

  String _field(Map row, String key) {
    if (key == 'name') return _value(row['display_name'] ?? row['name']);
    if (key == 'estimated_bytes' && row[key] is num) {
      return '${((row[key] as num) / (1 << 20)).toStringAsFixed(1)} MiB';
    }
    return _value(row[key]);
  }

  Widget _details(Map row) =>
      Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        for (final entry in _columns.entries.skip(1))
          Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child:
                  SelectableText('${entry.value} · ${_field(row, entry.key)}')),
      ]);

  void _openProgram(List<Map> group) {
    if (group.first['user_sid'] != null) {
      _showOwners(group);
      return;
    }
    showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
                title: Text(_field(group.first, 'name')),
                scrollable: true,
                content: _details(group.first),
                actions: [
                  TextButton(
                      onPressed: () => Navigator.pop(context),
                      child: Text(t('Close', 'Закрыть')))
                ]));
  }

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

  Future<void> _findRemovalOptions(
      {bool preserveNotice = false, String? reviewTarget}) async {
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
      final result = await admin.read('software_candidates', '', () => mounted,
          {if (reviewTarget != null) 'review_target': reviewTarget});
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
      if (mounted && (!preserveNotice || _removalNotice == null)) {
        setState(() => _removalNotice = windowsAdminError(error, t));
      }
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
    return _blocked.where((item) {
      if (item['scope'] != row['scope'] ||
          item['user_sid'] != row['user_sid']) {
        return false;
      }
      if (row['package_name'] case final String package) {
        return item['package_name'] == package;
      }
      return code.isNotEmpty
          ? _productCode(item) == code
          : _productCode(item).isEmpty && _sameLabels(item, row);
    }).firstOrNull;
  }

  String _removalReason(Map row) {
    if (!widget.canRemoveSoftware) {
      return t('Software removal permission is required.',
          'Требуются полномочия на удаление программ.');
    }
    if (_systemPackage(row)) {
      return t('Protected Windows system application.',
          'Защищённое системное приложение Windows.');
    }
    if (row['user_sid'] != null && row['scope'] != 'operator') {
      return t('Installed for a different Windows user.',
          'Установлено для другого пользователя Windows.');
    }
    final block = _removalBlock(row);
    if ((row['installer_type'] == 'appx' || row['kind'] == 'appx') &&
        block == null) {
      return _candidateJob == null
          ? t('Removal availability has not been verified',
              'Доступность удаления не проверена')
          : t('Windows did not confirm a removable Store package for this operator. System, provisioned and managed packages are protected.',
              'Windows не подтвердила удаляемый пакет Store для этого оператора. Системные, предустановленные и управляемые пакеты защищены.');
    }
    if (_removalOption(row)?['maintenance_review_failed'] == true) {
      return t(
          'Windows could not verify the approved uninstaller or its dependencies.',
          'Windows не подтвердила доверенность деинсталлятора или его зависимостей.');
    }
    if (_removalOption(row)?['personal_execution'] == false) {
      return t('The operator cannot remove this machine installation.',
          'У оператора недостаточно прав для удаления машинной установки.');
    }
    return switch (block?['reason']) {
      'windows_policy' =>
        t('Protected by corporate policy', 'Защищено корпоративной политикой'),
      'protected' => t('Protected Windows or security component',
          'Защищённый компонент Windows или средств безопасности'),
      'removal_approval_required' => t(
          'The uninstaller has not been approved by an administrator.',
          'Деинсталлятор ещё не утверждён администратором.'),
      'untrusted_registration' => t('Unsafe registry permissions',
          'Недоверенные права на запись в реестре'),
      'windows_permission' => t(
          'The operator does not have permission for this installation.',
          'У оператора недостаточно прав для этой установки.'),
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
    final initialJob = _candidateJob;
    if (admin == null || initialJob == null || _removalBusy) return;
    String job = initialJob;
    Map? review;
    setState(() => _removalBusy = true);
    try {
      final collected = await admin.read('software_candidates', '',
          () => mounted, {'review_target': fingerprint});
      if (!mounted) return;
      job = collected['candidate_job'] as String? ?? job;
      review = collected['review'] as Map?;
    } catch (error) {
      if (!mounted) return;
      setState(() => _removalNotice = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _removalBusy = false);
    }
    if (!mounted) return;
    try {
      final catalog = await admin.removalRecipes(0, fingerprint: fingerprint);
      if (!mounted) return;
      final scopes = (catalog['scopes'] as List).cast<Map>();
      final imageDigest = product['image_sha256'] as String?;
      final hint = product['profile_hint'] as String?;
      final sample = (catalog['rows'] as List)
          .whereType<Map>()
          .where((row) =>
              row['revoked_at'] == null &&
              row['image_sha256'] == imageDigest &&
              row['execution_profile'] != null)
          .firstOrNull;
      var verifiedDigest = '';
      var dependency = '';
      var useSample = sample != null;
      var elevated = hint != null && hint != 'machine-msi-cache';
      int? selected;
      final policy = await showDialog<Map<String, dynamic>>(
        context: context,
        builder: (context) => StatefulBuilder(
          builder: (context, update) {
            final needsDependency = elevated &&
                (hint == 'inno-silent' || hint == 'machine-msi-cache');
            final valid = selected != null &&
                (useSample ||
                    ((imageDigest == null || verifiedDigest == imageDigest) &&
                        (!needsDependency ||
                            (RegExp(r'^[a-f0-9]{64}$').hasMatch(dependency) &&
                                (review?['dependency_sha256'] == null ||
                                    review?['dependency_sha256'] ==
                                        dependency)))));
            return AlertDialog(
              title: Text(
                  t('Approve uninstall recipe', 'Утвердить рецепт удаления')),
              content: SizedBox(
                  width: 520,
                  child: SingleChildScrollView(
                      child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Text(
                          "${product['name']} · ${product['version']} · ${product['publisher'] ?? '—'}"),
                      if (sample != null)
                        CheckboxListTile(
                          value: useSample,
                          onChanged: (value) =>
                              update(() => useSample = value == true),
                          title: Text(t('Reuse verified corporate sample',
                              'Использовать проверенный корпоративный образец')),
                          subtitle: Text(
                              "${sample['approved_by']} · ${maintenanceTime(sample['created_at'])}"),
                        )
                      else
                        Text(t(
                            'Independent verification is required for a new recipe.',
                            'Для нового рецепта нужна независимая проверка.')),
                      if (!useSample && hint != null)
                        CheckboxListTile(
                          value: elevated,
                          onChanged: (value) =>
                              update(() => elevated = value == true),
                          title: Text(t('Allow device maintenance',
                              'Разрешить обслуживание устройства')),
                          subtitle: Text(switch (hint) {
                            'inno-silent' => 'Inno Setup /SILENT',
                            'standalone-s' => 'Standalone /S',
                            _ => t('Windows Installer cache',
                                'Кеш Windows Installer'),
                          }),
                        ),
                      ExpansionTile(
                        initiallyExpanded: !useSample &&
                            (imageDigest != null || needsDependency),
                        title: Text(
                            t('Verification details', 'Подробности проверки')),
                        children: [
                          SelectableText(fingerprint),
                          if (review?['dependency_sha256']
                              case final String observed)
                            SelectableText(
                                "${t('Reported dependency SHA-256', 'SHA-256 зависимости по данным агента')}: $observed"),
                          if (review != null)
                            Text(switch (review['signature_status']) {
                              'trusted' => t(
                                  'Windows recognized a trusted signature.',
                                  'Windows признала подпись доверенной.'),
                              'not_verified' => t(
                                  'Windows could not verify the signature.',
                                  'Windows не подтвердила доверенность подписи.'),
                              'not_applicable' => t(
                                  'Windows Installer package.',
                                  'Пакет Windows Installer.'),
                              _ => t('Signature check unavailable.',
                                  'Проверка подписи недоступна.'),
                            }),
                          if (imageDigest != null) ...[
                            SelectableText(
                                "${product['image_path']}\nSHA-256: $imageDigest"),
                            Text(t(
                                'Windows checks the signature when the maintenance recipe runs.',
                                'Windows проверяет подпись при выполнении рецепта обслуживания.')),
                            if (!useSample)
                              TextField(
                                onChanged: (value) => update(() =>
                                    verifiedDigest =
                                        value.trim().toLowerCase()),
                                decoration: InputDecoration(
                                    labelText: t(
                                        'Independently verified SHA-256',
                                        'Независимо проверенный SHA-256')),
                              ),
                          ],
                          if (!useSample && needsDependency)
                            TextField(
                              onChanged: (value) => update(() =>
                                  dependency = value.trim().toLowerCase()),
                              decoration: InputDecoration(
                                  labelText: hint == 'inno-silent'
                                      ? t('Verified uninstall log SHA-256 (.dat)',
                                          'Проверенный SHA-256 журнала удаления (.dat)')
                                      : t('Verified local MSI cache SHA-256',
                                          'Проверенный SHA-256 локального кеша MSI')),
                            ),
                        ],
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
                                  overflow: TextOverflow.ellipsis),
                            ),
                        ],
                        onChanged: (value) => update(() => selected = value),
                      ),
                    ],
                  ))),
              actions: [
                TextButton(
                    onPressed: () => Navigator.pop(context),
                    child: Text(t('Cancel', 'Отмена'))),
                FilledButton(
                  onPressed: !valid
                      ? null
                      : () => Navigator.pop(context, <String, dynamic>{
                            if (selected == -1)
                              'device_id': admin.deviceId
                            else
                              'ou_path': scopes[selected!]['ou_path'],
                            if (useSample)
                              'sample_recipe': sample!['id']
                            else ...{
                              if (imageDigest != null)
                                'verified_sha256': verifiedDigest,
                              if (elevated && hint != null) 'execution': hint,
                              if (needsDependency)
                                'dependency_sha256': dependency,
                            },
                          }),
                  child: Text(t('Approve', 'Утвердить')),
                ),
              ],
            );
          },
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

  Future<void> _remove(Map row) async {
    final admin = widget.softwareAdmin;
    if (admin == null ||
        _removalBusy ||
        _confirmingRemoval ||
        _refreshingPrograms) return;
    if (_candidateExpiry?.isAfter(DateTime.now()) != true) {
      await _findRemovalOptions();
      if (!mounted) return;
    }
    final pendingReview = _availableRemoval(row);
    if (pendingReview?['maintenance_review_required'] == true) {
      await _findRemovalOptions(
          reviewTarget: pendingReview!['target'] as String);
      if (!mounted) return;
      if (_availableRemoval(row) == null) {
        setState(() => _removalNotice = _removalReason(row));
        return;
      }
    }
    final product = _availableRemoval(row);
    final job = _candidateJob;
    if (product == null || job == null) {
      setState(() => _removalNotice = _removalReason(row));
      return;
    }
    final maintenance = product['maintenance'] == true;
    _confirmingRemoval = true;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(t('Uninstall program', 'Удалить программу')),
        content: Text([
          "${row['display_name'] ?? row['name']} · ${row['version'] ?? '—'}",
          _ownerLabel(row),
          t('Windows may require a restart.',
              'Windows может потребовать перезагрузку.'),
        ].join('\n')),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(t('Cancel', 'Отмена'))),
          FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(t('Uninstall', 'Удалить'))),
        ],
      ),
    );
    _confirmingRemoval = false;
    if (!mounted || confirmed != true || _removalBusy) return;
    setState(() {
      _removalBusy = true;
      _candidateJob = null;
      _candidates = [];
      _blocked = [];
      _removalNotice = t('Uninstalling program…', 'Удаление программы…');
    });
    try {
      final args = <String, dynamic>{
        'candidate_job': job,
        'target': product['target'],
      };
      final result = await admin.removeSoftware(args,
          maintenance: maintenance,
          active: () => mounted,
          onAwaitingInventory: () {
            if (mounted)
              setState(() => _removalNotice = t(
                  'Waiting for refreshed inventory',
                  'Ожидается обновлённая инвентаризация'));
          });
      if (!mounted) return;
      setState(() {
        _removalNotice = product['kind'] == 'msi' &&
                product['scope'] == 'operator' &&
                result['state'] == 'completed'
            ? t('Removal confirmed by Windows Installer',
                'Удаление подтверждено Windows Installer')
            : softwareRemovalOutcome(result['state'], result, t);
      });
      await _refreshPrograms(requestRefresh: false);
    } catch (error) {
      if (mounted) setState(() => _removalNotice = windowsAdminError(error, t));
    } finally {
      if (mounted) {
        setState(() => _removalBusy = false);
        await _findRemovalOptions(preserveNotice: true);
      }
    }
  }

  Future<void> _refreshPrograms({bool requestRefresh = true}) async {
    if (_refreshingPrograms) return;
    final previous =
        (_lastSnapshot?['metrics'] as Map?)?['software_received_at'];
    setState(() {
      _refreshingPrograms = true;
      _refreshNotice = null;
    });
    try {
      final requireFresh =
          requestRefresh ? widget.refreshPrograms != null : previous != null;
      if (requestRefresh) await widget.refreshPrograms?.call();
      for (var attempt = 0; attempt < 20 && mounted; attempt++) {
        final next = await widget.load() as Map;
        if (!mounted) return;
        final observed = (next['metrics'] as Map?)?['software_received_at'];
        if (!requireFresh || observed != null && observed != previous) {
          setState(() => _snapshot = Future.value(next));
          if (requestRefresh && widget.canRemoveSoftware)
            await _findRemovalOptions();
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

  bool _systemPackage(Map row) => row['system_app'] == true;

  String _ownerLabel(Map row) {
    if (row['user_sid'] == null)
      return t('All users', 'Для всех пользователей');
    return (row['owner_name'] ?? row['user_sid']).toString();
  }

  Map? _availableRemoval(Map row) {
    final option = _removalOption(row);
    if (!widget.canRemoveSoftware || option == null || _systemPackage(row))
      return null;
    return option['personal_execution'] == false &&
            option['maintenance'] != true
        ? null
        : option;
  }

  Future<void> _showOwners(List<Map> group, {bool uninstall = false}) async {
    final selected = await showDialog<Map>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(
            (group.first['display_name'] ?? group.first['name']).toString()),
        content: SizedBox(
            width: 440,
            child: SingleChildScrollView(
                child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (!uninstall) _details(group.first),
                for (final row in group)
                  ListTile(
                    title: Text(_ownerLabel(row)),
                    subtitle: Text([
                      if (row['owner_name'] != null) row['user_sid'],
                      if (widget.canRemoveSoftware &&
                          _availableRemoval(row) == null)
                        _removalReason(row),
                    ].whereType<String>().join(' · ')),
                    enabled: !uninstall || _availableRemoval(row) != null,
                    trailing: uninstall && _availableRemoval(row) != null
                        ? const Icon(Icons.delete_outline)
                        : null,
                    onTap: uninstall && _availableRemoval(row) != null
                        ? () => Navigator.pop(context, row)
                        : null,
                  ),
              ],
            ))),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(t('Close', 'Закрыть')))
        ],
      ),
    );
    if (mounted && selected != null) await _remove(selected);
  }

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
    final inventoryRows = [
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
      if (widget.administrationOnly) {
        final block = _removalBlock(entry);
        final candidate = _removalOption(entry);
        return (block?['approval_target'] is String &&
                block?['image_sha256'] != null) ||
            candidate != null &&
                candidate['scope'] == null &&
                (candidate['kind'] == 'msi' ||
                    candidate['image_sha256'] != null);
      }
      if (!_showSystem && _systemPackage(entry)) return false;
      if (_installer != 'all' && entry['installer'] != _installer) return false;
      if (_scope != 'all' && (entry['user_sid'] != null) != (_scope == 'user'))
        return false;
      if (_availability != 'all' &&
          (_availableRemoval(entry) != null) != (_availability == 'available'))
        return false;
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
    final groups = <(String, Object?, Object?, Object?, bool), List<Map>>{};
    for (final row in inventoryRows) {
      final key = (
        row['name'].toString().toLowerCase(),
        row['version'],
        row['publisher'],
        row['installer'],
        row['user_sid'] != null,
      );
      groups.putIfAbsent(key, () => []).add(row);
    }
    final rows = widget.administrationOnly
        ? inventoryRows.map((row) => <Map>[row]).toList()
        : groups.values.toList();
    final keys = _columns.keys
        .where((key) => key == 'name' || _visibleColumns.contains(key))
        .toList();
    String owners(List<Map> group) {
      final count = group.map((row) => row['user_sid']).toSet().length;
      return t('$count owners', 'Владельцев: $count');
    }

    return LayoutBuilder(
        builder: (context, bounds) => Column(children: [
              ConstrainedBox(
                  constraints:
                      BoxConstraints(maxHeight: bounds.maxHeight * .52),
                  child: SingleChildScrollView(
                      primary: false,
                      child: Column(children: [
                        if (metrics['additional_programs_status'] == 'failed')
                          Text(t(
                              'The AppX and user inventory could not be refreshed.',
                              'Не удалось обновить список AppX и пользовательских установок.')),
                        if (metrics['programs_truncated'] == true ||
                            metrics['additional_programs_truncated'] == true)
                          Text(t('The agent returned a partial inventory.',
                              'Агент передал неполный список программ.')),
                        SingleChildScrollView(
                            scrollDirection: Axis.horizontal,
                            child: Row(children: [
                              SizedBox(
                                  width: 210,
                                  child: TextField(
                                      decoration: InputDecoration(
                                          isDense: true,
                                          hintText: t('Search programs',
                                              'Поиск программ'),
                                          prefixIcon: const Icon(Icons.search,
                                              size: 18)),
                                      onChanged: (value) => setState(() =>
                                          _search =
                                              value.trim().toLowerCase()))),
                              IconButton(
                                  onPressed: _chooseColumns,
                                  tooltip: t('Columns', 'Столбцы'),
                                  icon: const Icon(Icons.view_column_outlined)),
                              const SizedBox(width: 8),
                              DropdownButton<String>(
                                value: _installer,
                                items: [
                                  DropdownMenuItem(
                                      value: 'all',
                                      child: Text(t('All installers',
                                          'Все установщики'))),
                                  const DropdownMenuItem(
                                      value: 'MSI', child: Text('MSI')),
                                  const DropdownMenuItem(
                                      value: 'EXE', child: Text('EXE')),
                                  const DropdownMenuItem(
                                      value: 'MSIX / AppX',
                                      child: Text('MSIX / AppX')),
                                  DropdownMenuItem(
                                      value: '—',
                                      child: Text(t('Unknown installer',
                                          'Тип неизвестен'))),
                                ],
                                onChanged: (value) =>
                                    setState(() => _installer = value!),
                              ),
                              DropdownButton<String>(
                                value: _sort,
                                items: [
                                  for (final column in _columns.entries)
                                    DropdownMenuItem(
                                        value: column.key,
                                        child: Text(column.value)),
                                ],
                                onChanged: (value) {
                                  if (value != null)
                                    setState(() => _sort = value);
                                },
                              ),
                              IconButton(
                                tooltip: t('Reverse sort order',
                                    'Обратить порядок сортировки'),
                                icon: Icon(_ascending
                                    ? Icons.arrow_upward
                                    : Icons.arrow_downward),
                                onPressed: () =>
                                    setState(() => _ascending = !_ascending),
                              ),
                              TextButton(
                                onPressed: inventoryRows.isEmpty
                                    ? null
                                    : () => _export(inventoryRows),
                                child: Text(t('Export CSV', 'Экспорт CSV')),
                              ),
                            ])),
                        SingleChildScrollView(
                            scrollDirection: Axis.horizontal,
                            child: Row(children: [
                              if (widget.administrationOnly &&
                                  widget.canRemoveSoftware)
                                Align(
                                  alignment: AlignmentDirectional.centerStart,
                                  child: Wrap(children: [
                                    TextButton.icon(
                                      onPressed:
                                          _removalBusy ? null : _manageRecipes,
                                      icon: const Icon(Icons.rule),
                                      label: Text(t('Uninstall recipes',
                                          'Рецепты удаления')),
                                    ),
                                    if (widget.canManageMaintenance)
                                      if (widget.softwareAdmin
                                          case final WindowsAdmin admin)
                                        TextButton.icon(
                                          onPressed: () async {
                                            await showDialog<void>(
                                              context: context,
                                              builder: (_) =>
                                                  MaintenancePolicyDialog(
                                                      admin: admin, text: t),
                                            );
                                          },
                                          icon: const Icon(Icons
                                              .admin_panel_settings_outlined),
                                          label: Text(t('Maintenance policies',
                                              'Политики обслуживания')),
                                        ),
                                  ]),
                                ),
                              if (!widget.administrationOnly)
                                Wrap(
                                    spacing: 12,
                                    crossAxisAlignment:
                                        WrapCrossAlignment.center,
                                    children: [
                                      Text(t("${rows.length} programs",
                                          "${rows.length} программ")),
                                      DropdownButton<String>(
                                        value: _scope,
                                        items: [
                                          DropdownMenuItem(
                                              value: 'all',
                                              child: Text(t('All scopes',
                                                  'Все области'))),
                                          DropdownMenuItem(
                                              value: 'user',
                                              child: Text(t('Per user',
                                                  'Для пользователя'))),
                                          DropdownMenuItem(
                                              value: 'machine',
                                              child: Text(t('All users',
                                                  'Для всех пользователей'))),
                                        ],
                                        onChanged: (value) =>
                                            setState(() => _scope = value!),
                                      ),
                                      if (widget.canRemoveSoftware)
                                        DropdownButton<String>(
                                          value: _availability,
                                          items: [
                                            DropdownMenuItem(
                                                value: 'all',
                                                child: Text(t(
                                                    'Any availability',
                                                    'Любая доступность'))),
                                            DropdownMenuItem(
                                                value: 'available',
                                                child: Text(t(
                                                    'Uninstall available',
                                                    'Удаление доступно'))),
                                            DropdownMenuItem(
                                                value: 'blocked',
                                                child: Text(t(
                                                    'Uninstall unavailable',
                                                    'Удаление недоступно'))),
                                          ],
                                          onChanged: (value) => setState(
                                              () => _availability = value!),
                                        ),
                                      FilterChip(
                                        label: Text(t('System packages',
                                            'Системные пакеты')),
                                        selected: _showSystem,
                                        onSelected: (value) =>
                                            setState(() => _showSystem = value),
                                      ),
                                    ]),
                              if (!widget.administrationOnly &&
                                  widget.softwareAdmin != null)
                                Wrap(spacing: 8, children: [
                                  TextButton(
                                    onPressed: () =>
                                        _removalHistory(widget.softwareAdmin!),
                                    child: Text(t('Software operation history',
                                        'История операций с ПО')),
                                  ),
                                ]),
                            ])),
                        if (rows.isEmpty && !_removalBusy)
                          Text(widget.administrationOnly
                              ? t('No recipes to review.',
                                  'Нет рецептов для проверки.')
                              : t('No matching programs.',
                                  'Нет программ по выбранным фильтрам.')),
                        if (_removalBusy) const LinearProgressIndicator(),
                        if (_removalNotice != null) Text(_removalNotice!),
                      ]))),
              Expanded(
                child: ProgramTable(
                  headings: [for (final key in keys) _columns[key]!],
                  rowCount: rows.length,
                  owners: (i) => !keys.contains('install_scope') &&
                          rows[i].first['user_sid'] != null
                      ? owners(rows[i])
                      : null,
                  onOpen: (index) => _openProgram(rows[index]),
                  action: !widget.canRemoveSoftware
                      ? null
                      : (index) {
                          if (_removalBusy) return const SizedBox.shrink();
                          final group = rows[index];
                          final row = group.first;
                          final available = group
                              .where((item) => _availableRemoval(item) != null);
                          if (widget.administrationOnly) {
                            final candidate = _removalOption(row);
                            final block = _removalBlock(row);
                            final recipe = candidate ?? block;
                            final fingerprint = candidate?['target'] ??
                                block?['approval_target'];
                            return IconButton(
                              tooltip: t('Review uninstall recipe',
                                  'Проверить рецепт удаления'),
                              onPressed: recipe == null ||
                                      fingerprint is! String
                                  ? null
                                  : () => _approveRecipe(recipe, fingerprint),
                              icon: const Icon(Icons.fact_check_outlined),
                            );
                          }
                          if (available.isEmpty) {
                            final reason = _removalReason(row);
                            return IconButton(
                              tooltip: reason,
                              icon: const Icon(Icons.info_outline),
                              onPressed: () => showDialog<void>(
                                context: context,
                                builder: (context) => AlertDialog(
                                  title: Text(t('Uninstall unavailable',
                                      'Удаление недоступно')),
                                  content: Text(reason),
                                  actions: [
                                    TextButton(
                                        onPressed: () => Navigator.pop(context),
                                        child: Text(t('Close', 'Закрыть')))
                                  ],
                                ),
                              ),
                            );
                          }
                          return IconButton.filledTonal(
                            tooltip: t('Uninstall', 'Удалить'),
                            onPressed: () => available.length > 1
                                ? _showOwners(group, uninstall: true)
                                : _remove(available.single),
                            icon: const Icon(Icons.delete_outline),
                          );
                        },
                  cells: (index) => [
                    for (final key in keys)
                      if (key == 'install_scope' &&
                          rows[index].first['user_sid'] != null)
                        owners(rows[index])
                      else
                        _field(rows[index].first, key),
                  ],
                ),
              ),
            ]));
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
              visualDensity: VisualDensity.compact,
              title: Text(
                  widget.programs && !state.hasError
                      ? t('Last successful software inventory',
                          'Последняя успешная инвентаризация ПО')
                      : state.hasError
                          ? snapshot == null
                              ? t('Could not load data',
                                  'Не удалось загрузить данные')
                              : t('Refresh failed. Showing previous data.',
                                  'Обновление не удалось. Показаны предыдущие данные.')
                          : metrics == null
                              ? t('No agent measurements', 'Нет замеров агента')
                              : snapshot?['fresh'] == true
                                  ? t('Agent measurements', 'Замеры агента')
                                  : t('Last known data',
                                      'Последние известные данные'),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis),
              subtitle: metrics == null
                  ? null
                  : Text(formatYesDeskTime(
                      widget.programs
                          ? metrics['additional_programs_received_at'] ??
                              (metrics['additional_programs_status'] == 'failed'
                                  ? null
                                  : metrics['software_received_at'])
                          : snapshot?['received_at'],
                      seconds: true)),
              trailing: widget.programs
                  ? LayoutBuilder(builder: (_, box) {
                      final refresh = _refreshingPrograms || _removalBusy
                          ? null
                          : _refreshPrograms;
                      final title =
                          t('Refresh programs', 'Обновить список программ');
                      return box.maxWidth >= 630
                          ? FilledButton.tonalIcon(
                              onPressed: refresh,
                              icon: const Icon(Icons.refresh),
                              label: Text(title))
                          : IconButton(
                              tooltip: title,
                              onPressed: refresh,
                              icon: const Icon(Icons.refresh));
                    })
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
