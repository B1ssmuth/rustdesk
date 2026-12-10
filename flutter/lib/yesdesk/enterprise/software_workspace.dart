import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:uuid/uuid.dart';

import '../date_time.dart';
import 'corporate_session.dart';
import 'managed_workspace.dart' show WorkspaceApi;
import 'software_assignment.dart';

class SoftwareWorkspace extends StatefulWidget {
  const SoftwareWorkspace({
    super.key,
    required this.api,
    required this.session,
    required this.text,
    required this.close,
    this.computer,
    this.initialTab = 0,
  });

  final WorkspaceApi api;
  final CorporateSession session;
  final String Function(String, String) text;
  final VoidCallback close;
  final String? computer;
  final int initialTab;

  @override
  State<SoftwareWorkspace> createState() => _SoftwareWorkspaceState();
}

class _SoftwareWorkspaceState extends State<SoftwareWorkspace> {
  late final _tabs = [
    0,
    1,
    if (widget.session.canManageSoftware) ...[2, 3, 4, 5]
  ];
  late int _tab = _tabs.contains(widget.initialTab) ? widget.initialTab : 0;
  List<String> _permissions = [];
  List<Map> _scopes = [];
  List<Map> _categories = [];
  List<Map> _products = [];
  List<Map> _packages = [];
  List<Map> _rows = [];
  Map? _settings;
  bool _busy = false;
  bool _more = false;
  bool _archived = false;
  bool _recent = false;
  bool _updatesOnly = false;
  String? _error;
  String? _category;
  final _query = TextEditingController();
  final _hotel = TextEditingController();
  final _ou = TextEditingController();
  final _version = TextEditingController();
  final _host = TextEditingController();
  String _jobFilter = '';
  int _offset = 0;

  String t(String en, String ru) => widget.text(en, ru);
  bool _can(String permission) => _permissions.contains(permission);

  @override
  void initState() {
    super.initState();
    _reload();
  }

  @override
  void dispose() {
    for (final controller in [_query, _hotel, _ou, _version, _host]) {
      controller.dispose();
    }
    super.dispose();
  }

  String _deploymentError(Object error) {
    if (error is CorporateApiError) {
      return switch (error.detail) {
        'msi_signature_invalid' => t(
            'The MSI signature is damaged or could not be validated.',
            'Подпись MSI повреждена или её проверка не пройдена.'),
        'msi_signature_untrusted' => t(
            'The MSI signing certificate chain is untrusted.',
            'Цепочка сертификатов подписи MSI не является доверенной.'),
        'msi_signing_ca_unavailable' => t(
            'The configured signing CA is unavailable.',
            'Настроенный сертификат проверки подписи недоступен.'),
        'msi_unsigned_confirmation_required' => t(
            'Confirm the unsigned package warning.',
            'Подтвердите предупреждение о неподписанном MSI.'),
        _ => softwareError(error),
      };
    }
    return softwareError(error);
  }

  String get _unsignedWarning => t(
      'This MSI has no digital signature. Verify its publisher and SHA-256 through a trusted source before continuing.',
      'У MSI отсутствует цифровая подпись. Перед продолжением сверьте издателя и SHA-256 по доверенному источнику.');

  Future<void> _execute(Future<void> Function() action) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await action();
    } catch (error) {
      if (mounted) setState(() => _error = _deploymentError(error));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  List<Map> _maps(Object? value) => (value as List? ?? []).cast<Map>();

  Future<void> _reload() => _execute(_fetch);

  Future<void> _fetch() async {
    if (_settings == null || _tab == 5) {
      final settings = await widget.api('/v2/software/settings') as Map;
      if (!mounted) return;
      setState(() {
        _settings = settings;
        _permissions = (settings['permissions'] as List).cast<String>();
      });
      final missing = settings['missing'] as List? ?? [];
      final scopes =
          widget.session.canManageSoftware && !missing.contains('gpo_scope')
              ? await widget.api('/v2/software/scopes') as List
              : const <Map>[];
      if (!mounted) return;
      setState(() => _scopes = scopes.cast<Map>());
    }
    if (_tab <= 1) {
      final data = await widget.api('/v2/software/catalog', query: {
        'q': _query.text.trim(),
        if (_category != null) 'category': _category!,
        'archived': '$_archived',
        'sort': _recent ? 'recent' : 'name',
        'offset': '$_offset',
      }) as Map;
      if (!mounted) return;
      setState(() {
        _categories = _maps(data['categories']);
        _products = _maps(data['products']);
        _packages = _maps(data['packages']);
        _more = data['more'] == true;
      });
    } else if (_tab == 3) {
      final data = await widget.api('/v2/software/inventory', query: {
        ..._inventoryQuery,
        'offset': '$_offset',
      }) as Map;
      if (mounted)
        setState(() {
          _rows = _maps(data['rows']);
          _more = data['more'] == true;
        });
    } else if (_tab == 2 || _tab == 4) {
      final data = await widget.api('/v2/software/jobs', query: {
        'offset': '$_offset',
        'history': '${_tab == 4}',
        if (_jobFilter.isNotEmpty) 'state': _jobFilter,
        if (widget.computer case final String id) 'computer': id,
      }) as Map;
      if (mounted)
        setState(() {
          _rows = _maps(data['rows']);
          _more = data['more'] == true;
        });
    }
  }

  Map<String, String> get _inventoryQuery => {
        'q': _query.text.trim(),
        'hotel': _hotel.text.trim(),
        'ou': _ou.text.trim(),
        'version': _version.text.trim(),
        'host': _host.text.trim(),
        'updates': '$_updatesOnly',
        if (widget.computer case final String id) ...{
          'computer': id,
          'details': 'true'
        },
      };

  Future<Map<String, String>?> _form(String title, Map<String, String> labels,
      {Map<String, String> current = const {},
      Map<String, Map<String, String>> choices = const {},
      Set<String> required = const {}}) async {
    final values = Map<String, String>.of(current);
    final key = GlobalKey<FormState>();
    return showDialog<Map<String, String>>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: 470,
          child: Form(
            key: key,
            child: SingleChildScrollView(
                child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                for (final entry in labels.entries)
                  if (choices[entry.key] case final Map<String, String> options)
                    DropdownButtonFormField<String>(
                      value: values[entry.key],
                      isExpanded: true,
                      decoration: InputDecoration(labelText: entry.value),
                      items: [
                        for (final option in options.entries)
                          DropdownMenuItem(
                              value: option.key, child: Text(option.value)),
                      ],
                      validator: (value) => options.containsKey(value)
                          ? null
                          : t('Required', 'Обязательно'),
                      onChanged: (value) => values[entry.key] = value!,
                    )
                  else
                    TextFormField(
                      initialValue: values[entry.key],
                      decoration: InputDecoration(labelText: entry.value),
                      validator: (value) => required.contains(entry.key) &&
                              (value ?? '').trim().isEmpty
                          ? t('Required', 'Обязательно')
                          : null,
                      onChanged: (value) => values[entry.key] = value.trim(),
                    ),
              ],
            )),
          ),
        ),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(t('Cancel', 'Отмена'))),
          FilledButton(
            onPressed: () {
              if (key.currentState!.validate()) Navigator.pop(context, values);
            },
            child: Text(t('Save', 'Сохранить')),
          ),
        ],
      ),
    );
  }

  Future<void> _categoryEditor([Map? row]) async {
    final values = await _form(
        t('Category', 'Категория'), {'name': t('Name', 'Название')},
        current: {if (row != null) 'name': row['name'] as String},
        required: {'name'});
    if (values == null || !mounted) return;
    await _execute(() async {
      final id = row?['id'] ?? const Uuid().v4();
      await widget.api('/v2/software/categories/$id',
          method: 'PUT', body: values);
      await _fetch();
    });
  }

  Future<void> _productEditor([Map? row]) async {
    final values = await _form(t('Software', 'Программа'), {
      'name': t('Name', 'Название'),
      'category_id': t('Category', 'Категория'),
      'publisher': t('Publisher', 'Издатель'),
      'description': t('Description', 'Описание'),
    }, current: {
      if (row != null)
        for (final key in ['name', 'publisher', 'description', 'category_id'])
          key: row[key].toString(),
      if (row == null && _categories.isNotEmpty)
        'category_id': _categories.first['id'] as String,
    }, choices: {
      'category_id': {
        for (final item in _categories)
          item['id'] as String: item['name'] as String
      },
    }, required: {
      'name'
    });
    if (values == null || !mounted) return;
    await _execute(() async {
      final id = row?['id'] ?? const Uuid().v4();
      await widget.api('/v2/software/products/$id',
          method: 'PUT', body: values);
      await _fetch();
    });
  }

  Future<bool> _confirm(String title, String detail) async {
    return await showDialog<bool>(
          context: context,
          builder: (context) => AlertDialog(
            title: Text(title),
            content: SelectableText(detail),
            actions: [
              TextButton(
                  onPressed: () => Navigator.pop(context, false),
                  child: Text(t('Cancel', 'Отмена'))),
              FilledButton(
                  onPressed: () => Navigator.pop(context, true),
                  child: Text(t('Confirm', 'Подтвердить'))),
            ],
          ),
        ) ??
        false;
  }

  Future<void> _upload(Map row) async {
    try {
      final picked = await FilePicker.platform.pickFiles(
          type: FileType.custom,
          allowedExtensions: ['msi', 'exe'],
          withData: false);
      final file = picked?.files.single;
      if (!mounted || file?.path == null) return;
      final values = await _form(file!.name, {
        'version': t('Version', 'Версия'),
        'architecture': t('Architecture', 'Архитектура'),
        'supported_os': t('Supported Windows', 'Поддерживаемые ОС'),
      }, current: {
        'architecture': 'x64'
      }, required: {
        'version'
      }, choices: {
        'architecture': {'x64': 'x64', 'x86': 'x86', 'arm64': 'ARM64'},
      });
      if (!mounted || values == null) return;
      await _execute(() async {
        final path = '/v2/software/products/${row['id']}/packages';
        final installer = File(file.path!);
        final query = {...values, 'filename': file.name};
        try {
          await widget.session.uploadInstaller(path, installer, query);
        } on CorporateApiError catch (error) {
          if (error.detail != 'msi_unsigned_confirmation_required') rethrow;
          if (!mounted ||
              !await _confirm(
                  t('Upload unsigned MSI', 'Загрузить неподписанный MSI'),
                  _unsignedWarning)) return;
          if (!mounted) return;
          await widget.session.uploadInstaller(
              path, installer, {...query, 'accept_unsigned': 'true'});
        }
        await _fetch();
      });
    } catch (error) {
      if (mounted) setState(() => _error = _deploymentError(error));
    }
  }

  Future<void> _approve(Map row) async {
    final unsigned = row['signature_verified'] == false;
    final warning = unsigned ? '\n\n$_unsignedWarning' : '';
    if (!await _confirm(t('Approve package', 'Утвердить пакет'),
        '${row['original_name']} · ${row['version']}\nSHA-256 ${row['sha256']}$warning')) {
      return;
    }
    if (!mounted) return;
    await _execute(() async {
      await widget.api('/v2/software/packages/${row['id']}/approve',
          method: 'POST', query: {if (unsigned) 'accept_unsigned': 'true'});
      await _fetch();
    });
  }

  Future<void> _assign(Map row, String action) async {
    final result = await showDialog<Map>(
      context: context,
      builder: (_) => SoftwareAssignment(
          api: widget.api,
          text: t,
          package: row,
          scopes: row['approved_at'] != null
              ? _scopes
              : _scopes
                  .where((scope) => scope['id'] == row['pilot_scope'])
                  .toList(),
          action: action,
          computer: widget.computer),
    );
    if (!mounted || result == null) return;
    await _showJob(result['id'] as String);
  }

  Future<void> _export(String name, List<Map> rows, List<String> fields) =>
      _saveCsv(name, Stream.fromIterable(rows), fields);

  Stream<Map> _inventoryRows(Map<String, String> query) async* {
    var offset = 0;
    while (true) {
      final result = await widget.api('/v2/software/inventory',
          query: {...query, 'offset': '$offset'}) as Map;
      final rows = _maps(result['rows']);
      for (final row in rows) {
        yield row;
      }
      if (result['more'] != true || rows.isEmpty) return;
      offset += rows.length;
    }
  }

  Future<void> _saveCsv(
      String name, Stream<Map> rows, List<String> fields) async {
    Directory? temporary;
    IOSink? output;
    try {
      final path = await FilePicker.platform.saveFile(
          fileName: '$name.csv',
          type: FileType.custom,
          allowedExtensions: ['csv']);
      if (path == null) return;
      temporary = await File(path).parent.createTemp('.yesdesk-csv-');
      final staging =
          File('${temporary.path}${Platform.pathSeparator}report.csv');
      output = staging.openWrite();
      String cell(Object? value) {
        final content = value?.toString() ?? '';
        final safe = RegExp(r'^\s*[=+\-@]|^[\t\r\n]').hasMatch(content)
            ? "'$content"
            : content;
        return '"${safe.replaceAll('"', '""')}"';
      }

      output.write('\uFEFF${fields.map(cell).join(',')}\r\n');
      await for (final row in rows) {
        output.write('${fields.map((key) => cell(row[key])).join(',')}\r\n');
      }
      await output.flush();
      await output.close();
      output = null;
      await staging.rename(path);
    } catch (error) {
      if (mounted) setState(() => _error = _deploymentError(error));
    } finally {
      try {
        await output?.close();
      } on FileSystemException {
        // Preserve the original export error.
      }
      try {
        if (temporary != null) await temporary.delete(recursive: true);
      } on FileSystemException {
        // Windows may still hold the staging file after a failed export.
      }
    }
  }

  String _status(Object? value) => switch (value) {
        'created' => t('Created · GPMC', 'Создано · GPMC'),
        'assigned' => t('Assigned', 'Назначено'),
        'completed' => t('Completed', 'Завершено'),
        'cancelled' => t('Cancelled', 'Отменено'),
        'awaiting_inventory' =>
          t('Awaiting inventory', 'Ожидает инвентаризации'),
        'awaiting_application' => t('Awaiting application evidence',
            'Ожидает подтверждения применения'),
        'installing' =>
          t('Installation started', 'Начало установки подтверждено'),
        'restart_required' => t('Restart required', 'Требуется перезагрузка'),
        'failed' => t('Installer error', 'Ошибка установщика'),
        'installed' => t('Installed', 'Установлено'),
        'removed' => t('Removed', 'Удалено'),
        'offline' => t('Offline', 'Недоступен'),
        'unconfirmed' => t('Unconfirmed', 'Не подтверждено'),
        _ => '—',
      };

  Future<void> _showJob(String id) async {
    try {
      final state = await widget.api('/v2/software/jobs/$id') as Map;
      if (!mounted) return;
      final job = state['job'] as Map;
      final targets = _maps(state['targets']);
      final action = job['operation'];
      final instruction = job['waiting_revision'] != null
          ? t('In GPMC use Redeploy application for this assigned package.',
              'В GPMC выберите «Повторно развернуть приложение» для этого пакета.')
          : switch (action) {
              'remove' => t(
                  'In GPMC remove the existing package and choose immediate uninstall.',
                  'В GPMC удалите существующее назначение с немедленным удалением приложения.'),
              'upgrade' => t(
                  'In GPMC assign the MSI to computers and configure its upgrade relationship.',
                  'В GPMC назначьте MSI компьютерам и настройте связь с предыдущим пакетом на вкладке «Обновления».'),
              _ => t(
                  'In GPMC, open Computer Configuration → Policies → Software Settings → Software installation. Add an assigned package from this UNC path.',
                  'В GPMC откройте «Конфигурация компьютера → Политики → Конфигурация программ → Установка программ». Добавьте пакет по этому UNC-пути в режиме назначения.'),
            };
      final next = await showDialog<String>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(
              '${job['name']} · ${job['version']} · ${_status(job['state'])}'),
          content: SizedBox(
              width: 720,
              height: 490,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  SelectableText(
                      'GPO ${job['gpo_id']}\n${job['group_dn']}\n${job['unc_path']}'),
                  if (job['state'] == 'created')
                    Padding(
                        padding: const EdgeInsets.symmetric(vertical: 8),
                        child: Text(instruction)),
                  Text(
                      '${job['created_by']} · ${formatYesDeskTime(job['created_at'], seconds: true)}'
                      ' · ${formatYesDeskTime(job['finished_at'], seconds: true)}'),
                  Expanded(
                      child: ListView.builder(
                    itemCount: targets.length,
                    itemBuilder: (_, index) {
                      final row = targets[index];
                      return ListTile(
                          dense: true,
                          title: Text('${row['hostname']} · ${row['host']}'),
                          subtitle: Text(
                              '${_status(row['status'])} · ${row['installed_version'] ?? '—'}'
                              '${row['installer_result'] == null ? '' : ' · MSI ${row['installer_result']}'}'
                              ' · ${formatYesDeskTime(row['last_heartbeat'], seconds: true)}'));
                    },
                  )),
                ],
              )),
          actions: [
            TextButton(
              onPressed: () => Clipboard.setData(
                  ClipboardData(text: job['unc_path'] as String)),
              child: Text(t('Copy UNC', 'Копировать UNC')),
            ),
            TextButton(
              onPressed: () => _export('yesdesk-deployment', targets, [
                'hostname',
                'host',
                'hotel',
                'status',
                'installed_version',
                'last_heartbeat'
              ]),
              child: const Text('CSV'),
            ),
            if (_can('deploy') &&
                ['created', 'assigned'].contains(job['state']))
              TextButton(
                  onPressed: () => Navigator.pop(context, 'reconcile'),
                  child: Text(t('Verify GPO and inventory',
                      'Проверить GPO и результат'))),
            if (_can('deploy') && job['state'] == 'created')
              TextButton(
                  onPressed: () => Navigator.pop(context, 'cancel'),
                  child: Text(t('Cancel job', 'Отменить задание'))),
            if (_can('deploy') &&
                job['state'] == 'assigned' &&
                action != 'remove')
              TextButton(
                  onPressed: () => Navigator.pop(context, 'retry'),
                  child: Text(t('Redeploy', 'Повторить развёртывание'))),
            TextButton(
                onPressed: () => Navigator.pop(context),
                child: Text(t('Close', 'Закрыть'))),
          ],
        ),
      );
      if (!mounted || next == null) return;
      if (next != 'reconcile' &&
          !await _confirm(t('Change deployment', 'Изменить развёртывание'),
              '${job['name']} · ${job['group_dn']}')) return;
      if (!mounted) return;
      await widget.api('/v2/software/jobs/$id/$next', method: 'POST');
      if (mounted) await _showJob(id);
    } catch (error) {
      if (mounted) setState(() => _error = _deploymentError(error));
    }
  }

  Widget _search(TextEditingController controller, String label) => SizedBox(
      width: 165,
      child: TextField(
          controller: controller,
          enabled: !_busy,
          decoration: InputDecoration(labelText: label),
          onSubmitted: (_) => _filter()));

  void _filter() {
    _offset = 0;
    _reload();
  }

  Widget _catalogToolbar() => Wrap(
        spacing: 10,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          _search(_query, t('Search', 'Поиск')),
          DropdownButton<String>(
            value: _category ?? '',
            items: [
              DropdownMenuItem(
                  value: '', child: Text(t('All categories', 'Все категории'))),
              for (final category in _categories)
                DropdownMenuItem(
                    value: category['id'] as String,
                    child: Text('${category['name']}')),
            ],
            onChanged: _busy
                ? null
                : (value) {
                    setState(() => _category = value == '' ? null : value);
                    _filter();
                  },
          ),
          FilterChip(
              label: Text(t('Archived', 'Архив')),
              selected: _archived,
              onSelected: _busy
                  ? null
                  : (value) {
                      setState(() => _archived = value);
                      _filter();
                    }),
          FilterChip(
              label: Text(t('Newest first', 'Сначала новые')),
              selected: _recent,
              onSelected: _busy
                  ? null
                  : (value) {
                      setState(() => _recent = value);
                      _filter();
                    }),
          if (_can('upload')) ...[
            TextButton(
                onPressed: _busy ? null : () => _categoryEditor(),
                child: Text(t('New category', 'Новая категория'))),
            if (_category != null)
              TextButton(
                  onPressed: _busy
                      ? null
                      : () => _categoryEditor(_categories
                          .firstWhere((row) => row['id'] == _category)),
                  child: Text(t('Edit category', 'Изменить категорию'))),
            TextButton(
                onPressed: !_busy && _categories.isNotEmpty
                    ? () => _productEditor()
                    : null,
                child: Text(t('New program', 'Новая программа'))),
          ],
        ],
      );

  Widget _packageTile(Map row) {
    final approved = row['approved_at'] != null;
    final msi = row['kind'] == 'msi';
    final pilot = row['pilot_approved_at'] != null;
    final pilotActive = _settings?['single_approver_pilot'] == true;
    return ListTile(
      dense: true,
      title: Text(
          '${row['original_name']} · ${row['version']} · ${row['architecture']}'),
      subtitle: Text((!msi
              ? t('MSI required', 'Требуется MSI-пакет')
              : approved
                  ? t('Approved', 'Утверждён')
                  : pilot
                      ? t('Pilot approval only', 'Утверждён только для пилота')
                      : t('Awaiting approval', 'Ожидает утверждения')) +
          (msi && row['signature_verified'] == false
              ? ' · ${t('Unsigned MSI', 'Неподписанный MSI')}'
              : '')),
      onTap: () => _message(
          t('Package details', 'Пакет'),
          '${row['original_name']}\nSHA-256 ${row['sha256']}\nProductCode ${row['msi_product_code'] ?? '—'}'
          '\nUpgradeCode ${row['msi_upgrade_code'] ?? '—'}\n${row['supported_os'] ?? ''}'
          '\n${row['added_by']} · ${formatYesDeskTime(row['added_at'], seconds: true)}'),
      trailing: Wrap(spacing: 4, children: [
        if (msi &&
            !approved &&
            _can('approve') &&
            row['approval_mode'] != 'unavailable')
          TextButton(
              onPressed: _busy ? null : () => _approve(row),
              child: Text(row['approval_mode'] == 'pilot'
                  ? t('Approve for pilot', 'Утвердить для пилота')
                  : t('Approve', 'Утвердить'))),
        if ((approved || (pilot && pilotActive)) && _can('deploy'))
          PopupMenuButton<String>(
            onSelected: (action) => _assign(row, action),
            itemBuilder: (_) => [
              PopupMenuItem(
                  value: 'install', child: Text(t('Install', 'Установить'))),
              PopupMenuItem(
                  value: 'upgrade', child: Text(t('Upgrade', 'Обновить'))),
              PopupMenuItem(
                  value: 'remove',
                  child: Text(t('Remove managed', 'Удалить управляемую'))),
            ],
          ),
      ]),
    );
  }

  Widget _catalog() => Column(children: [
        _catalogToolbar(),
        Expanded(
            child: _tab == 1
                ? ListView.builder(
                    itemCount: _packages.length,
                    itemBuilder: (_, index) => _packageTile(_packages[index]))
                : ListView.builder(
                    itemCount: _products.length,
                    itemBuilder: (_, index) {
                      final row = _products[index];
                      final archived = row['archived_at'] != null;
                      return ExpansionTile(
                        title: Text('${row['name']}'),
                        subtitle: Text(
                            '${row['publisher']} · ${row['description']}'
                            '${archived ? ' · ${t('Archived', 'Архив')}' : ''}'),
                        children: [
                          if (_can('upload') && !archived)
                            Wrap(children: [
                              TextButton(
                                  onPressed:
                                      _busy ? null : () => _productEditor(row),
                                  child: Text(t('Edit', 'Изменить'))),
                              TextButton(
                                  onPressed: _busy ? null : () => _upload(row),
                                  child: Text(
                                      t('Upload version', 'Загрузить версию'))),
                              TextButton(
                                  onPressed: _busy
                                      ? null
                                      : () async {
                                          if (await _confirm(
                                                  t('Archive', 'Архивировать'),
                                                  '${row['name']}') &&
                                              mounted) {
                                            await _execute(() async {
                                              await widget.api(
                                                  '/v2/software/products/${row['id']}/archive',
                                                  method: 'POST');
                                              await _fetch();
                                            });
                                          }
                                        },
                                  child: Text(t('Archive', 'Архивировать'))),
                            ]),
                          for (final package in _packages.where(
                              (package) => package['product_id'] == row['id']))
                            _packageTile(package),
                        ],
                      );
                    })),
      ]);

  Widget _jobs() => Column(children: [
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: DropdownButton<String>(
            value: _jobFilter,
            onChanged: _busy
                ? null
                : (value) {
                    setState(() => _jobFilter = value ?? '');
                    _filter();
                  },
            items: [
              DropdownMenuItem(
                  value: '', child: Text(t('All statuses', 'Все статусы'))),
              for (final state in _tab == 4
                  ? ['completed', 'cancelled']
                  : ['created', 'assigned'])
                DropdownMenuItem(value: state, child: Text(_status(state))),
            ],
          ),
        ),
        Expanded(
            child: ListView.builder(
                itemCount: _rows.length,
                itemBuilder: (_, index) {
                  final row = _rows[index];
                  return ListTile(
                    title: Text(
                        '${row['name']} · ${row['version']} · ${_status(row['state'])}'),
                    subtitle: Text(
                        'GPO ${row['gpo_id']} · ${row['targets']} · ${row['created_by']}'
                        ' · ${formatYesDeskTime(row['created_at'], seconds: true)}'),
                    onTap: () => _showJob(row['id'] as String),
                  );
                })),
      ]);

  Future<void> _showInventory(Map row) async {
    try {
      final query = {
        ..._inventoryQuery,
        'q': '${row['name']}',
        'details': 'true'
      };
      final result =
          await widget.api('/v2/software/inventory', query: query) as Map;
      if (!mounted) return;
      final machines = _maps(result['rows']);
      await showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text('${row['name']}'),
          content: SizedBox(
              width: 680,
              height: 400,
              child: ListView.builder(
                itemCount: machines.length,
                itemBuilder: (_, index) {
                  final machine = machines[index];
                  return ListTile(
                      title: Text(
                          '${machine['hostname']} · ${machine['dns_name']}'),
                      subtitle: Text(
                          '${machine['hotel']} · ${machine['version'] ?? '—'} → ${machine['available'] ?? '—'}'));
                },
              )),
          actions: [
            TextButton(
                onPressed: () => _saveCsv(
                        'yesdesk-software-computers', _inventoryRows(query), [
                      'hostname',
                      'dns_name',
                      'hotel',
                      'version',
                      'available',
                      'inventory_at'
                    ]),
                child: const Text('CSV')),
            TextButton(
                onPressed: () => Navigator.pop(context),
                child: Text(t('Close', 'Закрыть'))),
          ],
        ),
      );
    } catch (error) {
      if (mounted) setState(() => _error = _deploymentError(error));
    }
  }

  Widget _inventory() => Column(children: [
        Wrap(
            spacing: 10,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              _search(_query, t('Program', 'Программа')),
              _search(_hotel, t('Hotel', 'Отель')),
              _search(_ou, 'OU'),
              _search(_version, t('Version', 'Версия')),
              if (widget.computer == null)
                _search(_host, t('Computer', 'Компьютер')),
              FilterChip(
                  label: Text(t('Updates only', 'Только обновления')),
                  selected: _updatesOnly,
                  onSelected: _busy
                      ? null
                      : (value) {
                          setState(() => _updatesOnly = value);
                          _filter();
                        }),
              TextButton(
                  onPressed: _busy ? null : _filter,
                  child: Text(t('Apply', 'Применить'))),
              if (_rows.isNotEmpty)
                TextButton(
                    onPressed: () => _saveCsv(
                        'yesdesk-software',
                        _inventoryRows(_inventoryQuery),
                        widget.computer == null
                            ? [
                                'name',
                                'publisher',
                                'available',
                                'computers',
                                'updates'
                              ]
                            : [
                                'name',
                                'publisher',
                                'hostname',
                                'version',
                                'available',
                                'inventory_at'
                              ]),
                    child: const Text('CSV')),
            ]),
        Expanded(
            child: ListView.builder(
                itemCount: _rows.length,
                itemBuilder: (_, index) {
                  final row = _rows[index];
                  return ListTile(
                    title: Text('${row['name']} · ${row['publisher']}'),
                    subtitle: Text(widget.computer == null
                        ? '${t('Computers', 'Компьютеров')} ${row['computers']} · ${t('Updates', 'Обновлений')} ${row['updates']}'
                            ' · ${t('Available', 'Доступно')} ${row['available'] ?? '—'}'
                        : '${t('Installed', 'Установлено')} ${row['version'] ?? '—'}'
                            ' · ${t('Available', 'Доступно')} ${row['available'] ?? '—'}'),
                    onTap: widget.computer == null
                        ? () => _showInventory(row)
                        : null,
                    trailing: widget.computer != null &&
                            row['newer'] == true &&
                            _can('deploy')
                        ? TextButton(
                            onPressed: () => _assign({
                              'id': row['package_id'],
                              'version': row['available'],
                              'msi_name': row['name'],
                              'architecture': ''
                            }, 'upgrade'),
                            child: Text(t('Upgrade', 'Обновить')),
                          )
                        : null,
                  );
                })),
      ]);

  Future<void> _testShare(String unc) => _execute(() async {
        final visible =
            await Directory(unc).exists().timeout(const Duration(seconds: 8));
        if (mounted)
          await _message(
              'SMB',
              visible
                  ? t('The share is readable in this Windows session.',
                      'Папка доступна в текущем сеансе Windows.')
                  : t('The share is unavailable in this Windows session.',
                      'Папка недоступна в текущем сеансе Windows.'));
      });

  Future<void> _message(String title, String detail) => showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(title),
          content: SelectableText(detail),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(context),
                child: Text(t('Close', 'Закрыть')))
          ],
        ),
      );

  String _missingSetting(Object? key) => switch (key) {
        'unc' => t('Set a valid installer UNC path.',
            'Укажите корректный UNC-путь установщиков.'),
        'volume' => t('Mount the package volume and grant read/write access.',
            'Подключите том пакетов и выдайте права чтения и записи.'),
        'msi_verification' => t(
            'Configure the MSI inspection and signature tools.',
            'Настройте средства проверки MSI и подписи.'),
        'gpo_scope' => t(
            'Configure a dedicated GPO, OU and computer security group.',
            'Настройте выделенную GPO, подразделение OU и группу компьютеров.'),
        'pilot_scope' => t('Check the pilot scope and its dedicated SMB share.',
            'Проверьте пилотную область и отдельный SMB-ресурс.'),
        _ => t('Check deployment configuration.',
            'Проверьте настройки развёртывания.'),
      };

  Widget _configuration() => ListView(children: [
        if (_settings case final Map settings) ...[
          for (final item in settings['missing'] as List? ?? [])
            ListTile(
                dense: true,
                leading: const Icon(Icons.info_outline),
                title: Text(_missingSetting(item))),
          ListTile(
            title: Text(t('Domain workstation checks',
                'Проверки на доменном компьютере')),
            subtitle: Text(t(
              'Check package read access as a target computer, effective GPO in gpresult and the installed product after reboot.',
              'Проверьте чтение пакета от имени целевого компьютера, применение GPO через gpresult и наличие программы после перезагрузки.',
            )),
          ),
          ListTile(
              title:
                  Text(t('Persistent package volume', 'Постоянное хранилище')),
              subtitle: Text('${settings['unc'] ?? '—'} · '
                  '${settings['volume_ready'] == true ? t('available on Management', 'доступно в Management') : t('unavailable', 'недоступно')}')),
          if (settings['unc'] case final String unc)
            ListTile(
              title: Text(t('SMB access for the current operator',
                  'Доступ к SMB для текущего оператора')),
              trailing: TextButton(
                  onPressed: _busy ? null : () => _testShare(unc),
                  child: Text(t('Verify', 'Проверить'))),
            ),
          ListTile(
              title: Text(t('Signature and MSI validation',
                  'Проверка подписи и формата MSI')),
              subtitle: Text(settings['verifiers_ready'] != true
                  ? t('Verification tools unavailable',
                      'Средства проверки недоступны')
                  : switch (settings['msi_trust']) {
                      'configured' => t('Corporate trust bundle',
                          'Корпоративная цепочка доверия'),
                      'system' =>
                        t('System trust store', 'Системное хранилище доверия'),
                      'unavailable' => t('Configured trust bundle unavailable',
                          'Настроенная цепочка доверия недоступна'),
                      _ => t('Configured', 'Настроено'),
                    })),
        ],
        for (final scope in _scopes)
          ListTile(
              title: Text('${scope['label']} · ${scope['gpo']}'),
              subtitle: Text('${scope['link_ou']}\n${scope['group']}'),
              trailing: TextButton(
                  onPressed: _busy
                      ? null
                      : () => _execute(() async {
                            final policy = await widget.api(
                                '/v2/software/scopes/${scope['id']}') as Map;
                            if (mounted)
                              await _confirm(
                                  '${policy['name']}',
                                  'GPO ${policy['version']} · ${t('Computers', 'Компьютеров')} ${policy['computers']}'
                                      '\n${t('Link active', 'Связь активна')} · ${policy['linked'] == true ? '✓' : '—'}'
                                      '\n${t('Security filtering', 'Фильтрация безопасности')} · ${policy['acl'] == true ? '✓' : '—'}'
                                      '\nGPSI · ${policy['gpsi'] == true ? '✓' : '—'}'
                                      '\n${(policy['members'] as List? ?? []).join(', ')}');
                          }),
                  child: Text(t('Verify', 'Проверить')))),
      ]);

  @override
  Widget build(BuildContext context) => DefaultTabController(
        initialIndex: _tabs.indexOf(_tab),
        length: _tabs.length,
        child: Column(children: [
          Row(children: [
            IconButton(
                onPressed: widget.close,
                icon: const Icon(Icons.arrow_back),
                tooltip: t('Close', 'Закрыть')),
            Expanded(
                child: Text(t('Software deployment', 'Развёртывание ПО'),
                    style: Theme.of(context).textTheme.titleLarge)),
            IconButton(
                onPressed: _busy ? null : _reload,
                icon: const Icon(Icons.refresh),
                tooltip: t('Refresh', 'Обновить')),
          ]),
          if (_settings?['single_approver_pilot'] == true)
            ListTile(
              leading: const Icon(Icons.info_outline),
              dense: true,
              title: Text(t('Pilot mode: self-approval of software is enabled',
                  'Пилотный режим: разрешено самостоятельное утверждение ПО')),
            ),
          IgnorePointer(
              ignoring: _busy,
              child: TabBar(
                isScrollable: true,
                onTap: (index) async {
                  final value = _tabs[index];
                  if (_tab == value) return;
                  setState(() {
                    _tab = value;
                    _offset = 0;
                    _jobFilter = '';
                    _rows = [];
                    _more = false;
                  });
                  if (!_busy) await _reload();
                },
                tabs: [
                  for (final tab in _tabs)
                    Tab(
                        text: switch (tab) {
                      0 => t('Catalog', 'Каталог'),
                      1 => t('Packages', 'Пакеты'),
                      2 => t('Deployments', 'Развёртывания'),
                      3 => t('Updates', 'Обновления'),
                      4 => t('History', 'История'),
                      _ => t('Settings', 'Настройки'),
                    }),
                ],
              )),
          if (_busy) const LinearProgressIndicator(),
          if (_error case final String error)
            Padding(
                padding: const EdgeInsets.all(8), child: SelectableText(error)),
          Expanded(
              child: switch (_tab) {
            0 || 1 => _catalog(),
            2 || 4 => _jobs(),
            3 => _inventory(),
            _ => _configuration(),
          }),
          if (_offset > 0 || _more)
            Row(mainAxisAlignment: MainAxisAlignment.center, children: [
              IconButton(
                  onPressed: _busy || _offset == 0
                      ? null
                      : () {
                          setState(() => _offset -= 100);
                          _reload();
                        },
                  icon: const Icon(Icons.chevron_left)),
              Text('${_offset ~/ 100 + 1}'),
              IconButton(
                  onPressed: _busy || !_more
                      ? null
                      : () {
                          setState(() => _offset += 100);
                          _reload();
                        },
                  icon: const Icon(Icons.chevron_right)),
            ]),
        ]),
      );
}
