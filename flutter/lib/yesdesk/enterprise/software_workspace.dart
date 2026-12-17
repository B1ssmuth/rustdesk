import 'dart:async';
import 'dart:io';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import 'corporate_session.dart';
import 'device_monitoring.dart';
import 'windows_admin.dart';
import 'managed_workspace.dart' show WorkspaceApi;
import 'windows_software_history.dart';

class SoftwareWorkspace extends StatefulWidget {
  const SoftwareWorkspace({
    super.key,
    required this.api,
    required this.session,
    required this.text,
  });

  final WorkspaceApi api;
  final CorporateSession session;
  final String Function(String, String) text;

  @override
  State<SoftwareWorkspace> createState() => _SoftwareWorkspaceState();
}

class _SoftwareWorkspaceState extends State<SoftwareWorkspace> {
  static const _base = '/v2/software/agent';
  final _query = TextEditingController();
  final _targets = <String, String>{};
  final _jobs = <String, Map>{};
  List<Map> _devices = [];
  List<Map> _packages = [];
  String? _packageId;
  String? _error;
  int _deviceOffset = 0;
  bool _moreDevices = false;
  bool _finding = false;
  bool _dispatching = false;
  bool _dragging = false;
  double? _uploadProgress;
  Completer<void>? _cancelUpload;

  String t(String en, String ru) => widget.text(en, ru);

  @override
  void initState() {
    super.initState();
    unawaited(_findDevices());
    unawaited(_loadPackages());
  }

  @override
  void dispose() {
    if (_cancelUpload case final cancel? when !cancel.isCompleted) {
      cancel.complete();
    }
    _query.dispose();
    super.dispose();
  }

  String _message(Object error) {
    final detail = error is CorporateApiError ? error.detail : null;
    return switch (detail) {
      'msi_signature_invalid' =>
        t('The digital signature is damaged.', 'Цифровая подпись повреждена.'),
      'msi_signature_untrusted' => t(
          'The signing certificate chain is untrusted.',
          'Цепочка подписи не является доверенной.'),
      'msi_timestamp_untrusted' => t(
          'The timestamp authority chain is untrusted.',
          'Цепочка службы отметок времени не является доверенной.'),
      'msi_timestamp_invalid' => t(
          'The installer timestamp could not be verified.',
          'Не удалось проверить отметку времени установщика.'),
      'msi_signing_ca_unavailable' || 'msi_signature_verifier_unavailable' => t(
          'Signature verification is unavailable.',
          'Проверка подписи недоступна.'),
      'software_exe_unsupported' => t(
          'This EXE release has no verified installation recipe.',
          'Для этого выпуска EXE нет проверенного способа установки.'),
      'software_storage_unavailable' =>
        t('Package storage is unavailable.', 'Хранилище пакетов недоступно.'),
      'software_upload_limit' =>
        t('The 512 MiB limit was exceeded.', 'Превышен лимит 512 МиБ.'),
      'software_file_type' => t('Select an MSI or a supported EXE.',
          'Выберите MSI или поддерживаемый EXE.'),
      'software_managed_by_policy' => t(
          'The product is managed by an existing Windows policy.',
          'Продукт управляется действующей политикой Windows.'),
      'Agent update required' => t('Update the agent for software deployment.',
          'Для развёртывания ПО обновите агент.'),
      'Native agent unavailable' =>
        t('The agent is unavailable.', 'Агент недоступен.'),
      'Software operation already pending' => t(
          'A software job is already pending.',
          'Уже выполняется задание по управлению ПО.'),
      _ => switch (error) {
          CorporateApiError(statusCode: 403) =>
            t('Permission denied.', 'Недостаточно полномочий.'),
          CorporateApiError(statusCode: 413) =>
            t('The 512 MiB limit was exceeded.', 'Превышен лимит 512 МиБ.'),
          CorporateApiError(statusCode: 422) => t(
              'The installer metadata could not be validated.',
              'Не удалось проверить метаданные установщика.'),
          _ => t('The software operation could not be completed.',
              'Не удалось выполнить операцию с ПО.'),
        },
    };
  }

  Future<void> _loadPackages() async {
    try {
      final data = await widget.api('$_base/packages') as Map;
      if (mounted)
        setState(() => _packages = (data['rows'] as List).cast<Map>());
    } catch (error) {
      if (mounted) setState(() => _error = _message(error));
    }
  }

  Future<void> _findDevices([int offset = 0]) async {
    if (_finding) return;
    setState(() => _finding = true);
    try {
      final data = await widget.api('$_base/devices', query: {
        'q': _query.text.trim(),
        'offset': '$offset',
      }) as Map;
      if (!mounted) return;
      setState(() {
        _devices = (data['rows'] as List).cast<Map>();
        _moreDevices = data['more'] == true;
        _deviceOffset = offset;
        for (final row in _devices) {
          if (_targets.containsKey(row['id'])) {
            _targets[row['id'] as String] = row['hostname'] as String;
          }
        }
      });
    } catch (error) {
      if (mounted) setState(() => _error = _message(error));
    } finally {
      if (mounted) setState(() => _finding = false);
    }
  }

  Future<bool> _confirm(String title, String detail) async =>
      await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(title),
          content: Text(detail),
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

  Future<void> _pick() async {
    try {
      final result = await FilePicker.platform.pickFiles(
          type: FileType.custom,
          allowedExtensions: ['msi', 'exe'],
          withData: false);
      if (!mounted || result == null) return;
      final file = result.files.single;
      if (file.path != null) await _upload(file.path!, file.name);
    } catch (error) {
      if (mounted) setState(() => _error = _message(error));
    }
  }

  Future<void> _upload(String path, String name) async {
    if (_cancelUpload != null || _dispatching) return;
    final cancel = Completer<void>();
    setState(() {
      _cancelUpload = cancel;
      _uploadProgress = 0;
      _error = null;
    });
    Future<Map> send({String? confirmed}) => widget.session.uploadInstaller(
          '$_base/packages',
          File(path),
          {
            'filename': name,
            if (confirmed == 'unsigned') 'accept_unsigned': 'true',
            if (confirmed != null && confirmed != 'unsigned')
              'accept_signature': confirmed,
          },
          cancelled: cancel.future,
          onProgress: (progress) {
            if (mounted && !cancel.isCompleted)
              setState(() => _uploadProgress = progress);
          },
        );
    try {
      final bytes = await File(path).length();
      if (bytes < 1 || bytes > 512 * 1024 * 1024) {
        throw CorporateApiError(413, 'software_upload_limit');
      }
      Map package;
      try {
        package = await send();
      } on CorporateApiError catch (error) {
        final warning = switch (error.detail) {
          'msi_unsigned_confirmation_required' => 'unsigned',
          'msi_signer_untrusted_confirmation_required' => 'signer_untrusted',
          'msi_tsa_untrusted_confirmation_required' => 'tsa_untrusted',
          'msi_signer_and_tsa_untrusted_confirmation_required' =>
            'signer_and_tsa_untrusted',
          _ => null,
        };
        if (warning == null) rethrow;
        final explanation = warning == 'unsigned'
            ? t('The installer has no digital signature. Verify its origin before uploading.',
                'Цифровая подпись отсутствует. Проверьте происхождение установщика перед загрузкой.')
            : t('The signature and file integrity were checked. The local certificate store does not trust the indicated chain. Confirm that you trust the source of this installer.',
                'Подпись и целостность файла проверены. Указанная цепочка не является доверенной для локального хранилища сертификатов. Подтвердите, что доверяете источнику установщика.');
        if (!mounted ||
            cancel.isCompleted ||
            !await _confirm(_signatureLabel(warning), explanation)) {
          return;
        }
        if (!mounted || cancel.isCompleted) return;
        setState(() => _uploadProgress = 0);
        package = await send(confirmed: warning);
      }
      if (!mounted || cancel.isCompleted) return;
      setState(() {
        _packages = [
          package,
          ..._packages.where((row) => row['id'] != package['id'])
        ];
        _packageId = package['id'] as String;
      });
    } catch (error) {
      if (mounted && !cancel.isCompleted)
        setState(() => _error = _message(error));
    } finally {
      if (mounted)
        setState(() {
          _cancelUpload = null;
          _uploadProgress = null;
        });
    }
  }

  Future<void> _dispatch() async {
    final selected = _packageId;
    if (selected == null || _targets.isEmpty || _dispatching) return;
    final targets = Map<String, String>.of(_targets);
    if (!await _confirm(
            t('Install or update software', 'Установить или обновить ПО'),
            t('Run the selected installer on ${targets.length} computer(s)?',
                'Запустить выбранный установщик на компьютерах (${targets.length})?')) ||
        !mounted ||
        _dispatching) return;
    setState(() {
      _dispatching = true;
      _jobs.clear();
      _error = null;
    });
    try {
      for (final target in targets.entries) {
        if (!mounted) return;
        final path = '/v2/devices/${target.key}/native-windows/jobs';
        try {
          final result = await widget.api(path, method: 'POST', body: {
            'operation': 'software_install',
            'arguments': {'package': selected},
            'confirmed': true,
          }) as Map;
          if (!mounted) return;
          setState(() => _jobs[target.key] = {...result, 'name': target.value});
        } catch (error) {
          if (!mounted) return;
          setState(() => _jobs[target.key] = {
                'name': target.value,
                'error': _message(error)
              });
        }
      }
      final deadline = DateTime.now().add(const Duration(minutes: 22));
      while (mounted && DateTime.now().isBefore(deadline)) {
        final active = _jobs.entries
            .where((entry) => const {'queued', 'running', 'scheduled'}
                .contains(entry.value['state']))
            .toList();
        if (active.isEmpty) return;
        await Future<void>.delayed(const Duration(seconds: 3));
        if (!mounted) return;
        final updates = await Future.wait(active.map((entry) async {
          final row = entry.value;
          try {
            final status = await widget.api(
                    '/v2/devices/${entry.key}/native-windows/jobs/${row['id']}')
                as Map;
            return MapEntry(entry.key, {...status, 'name': row['name']});
          } catch (error) {
            return MapEntry(entry.key, {...row, 'error': _message(error)});
          }
        }));
        if (mounted) setState(() => _jobs.addEntries(updates));
      }
    } finally {
      if (mounted) setState(() => _dispatching = false);
    }
  }

  String _signatureLabel(Object? signature) => switch (signature) {
        'verified' => t('Signature verified', 'Подпись проверена'),
        'signer_untrusted' =>
          t('Signer chain is untrusted', 'Нет доверия к цепочке подписанта'),
        'tsa_untrusted' =>
          t('Timestamp chain is untrusted', 'Нет доверия к цепочке TSA'),
        'signer_and_tsa_untrusted' => t(
            'Signer and timestamp chains are untrusted',
            'Нет доверия к цепочкам подписанта и TSA'),
        'unsigned' => t('Unsigned', 'Без подписи'),
        _ => t('Signature status unavailable', 'Статус подписи недоступен'),
      };

  String _packageLabel(Map row) {
    final metadata = row['metadata'] as Map;
    final name = metadata['name'].toString();
    final version = metadata['version'].toString();
    final vendorVersions = RegExp(r'\d+(?:\.\d+){1,3}').allMatches(name);
    List<int?> parts(String value) =>
        (value.split('.') + ['0', '0', '0']).take(4).map(int.tryParse).toList();
    final normalized = parts(version).join('.');
    final includesVersion =
        vendorVersions.any((match) => parts(match[0]!).join('.') == normalized);
    return '${includesVersion ? name : '$name $version'} · ${metadata['architecture']}';
  }

  Widget _job(Map row) {
    final progress = (row['size'] as num? ?? 0) > 0
        ? (row['received'] as num? ?? 0) / (row['size'] as num)
        : 0.0;
    return ListTile(
      dense: true,
      title: Text(row['name'].toString()),
      subtitle: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(
            row['error'] as String? ??
                softwareRemovalOutcome(
                    row['state'], row['result'] as Map? ?? {}, t,
                    installing: true),
            style: const TextStyle(fontWeight: FontWeight.w600)),
        if (row['state'] == 'running' && row['installer_started'] != true)
          LinearProgressIndicator(value: progress.clamp(0, 1).toDouble()),
      ]),
    );
  }

  Future<void> _programs(Map device, {required bool recipes}) async {
    if (!widget.session.canManageSoftware) return;
    final id = device['id'] as String;
    final admin = WindowsAdmin(id, widget.api, deviceId: id, native: true);
    var expanded = false;
    await showDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
          builder: (context, resize) => Dialog(
                insetPadding:
                    expanded ? EdgeInsets.zero : const EdgeInsets.all(24),
                child: SizedBox(
                    width: expanded ? double.infinity : 1100,
                    height: expanded ? double.infinity : 720,
                    child: ListenableBuilder(
                        listenable: widget.session,
                        builder: (context, _) {
                          if (!widget.session.canManageSoftware) {
                            return Center(
                                child: TextButton(
                                    onPressed: () => Navigator.pop(context),
                                    child: Text(t('Access revoked. Close',
                                        'Доступ отозван. Закрыть'))));
                          }
                          return Column(children: [
                            ListTile(
                                dense: true,
                                title: Text(device['hostname'] as String,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis),
                                trailing: Row(
                                    mainAxisSize: MainAxisSize.min,
                                    children: [
                                      IconButton(
                                          icon: Icon(expanded
                                              ? Icons.fullscreen_exit
                                              : Icons.fullscreen),
                                          tooltip: expanded
                                              ? t('Restore', 'Свернуть')
                                              : t('Expand', 'Развернуть'),
                                          onPressed: () => resize(
                                              () => expanded = !expanded)),
                                      IconButton(
                                          icon: const Icon(Icons.close),
                                          tooltip: t('Close', 'Закрыть'),
                                          onPressed: () =>
                                              Navigator.pop(context))
                                    ])),
                            Expanded(
                                child: DeviceMonitoring(
                              text: t,
                              programs: true,
                              administrationOnly: recipes,
                              canRemoveSoftware: true,
                              softwareAdmin: admin,
                              canManageMaintenance: false,
                              refreshPrograms: () async => widget.api(
                                  '$_base/devices/$id/refresh',
                                  method: 'POST'),
                              load: () => widget.api(
                                  '/v2/devices/$id/monitoring',
                                  query: {'programs': 'true'}),
                            )),
                          ]);
                        })),
              )),
    );
  }

  @override
  Widget build(BuildContext context) {
    final selected =
        _packages.where((row) => row['id'] == _packageId).firstOrNull;
    return Material(
      child: Column(children: [
        ListTile(
          dense: true,
          title: Text(t('Software deployment', 'Развёртывание ПО')),
        ),
        if (_error != null) Text(_error!),
        Expanded(
            child: ListView(
                padding: const EdgeInsets.symmetric(horizontal: 16),
                children: [
              DropTarget(
                enable: Platform.isWindows &&
                    _cancelUpload == null &&
                    !_dispatching,
                onDragEntered: (_) => setState(() => _dragging = true),
                onDragExited: (_) => setState(() => _dragging = false),
                onDragDone: (detail) {
                  setState(() => _dragging = false);
                  if (detail.files.length == 1) {
                    final file = detail.files.single;
                    unawaited(_upload(file.path, file.name));
                  }
                },
                child: ListTile(
                  tileColor: _dragging
                      ? Theme.of(context).colorScheme.surfaceContainerHighest
                      : null,
                  title: Text(t('Drop an MSI or supported EXE here',
                      'Перетащите MSI или поддерживаемый EXE')),
                  trailing: TextButton(
                      onPressed:
                          _cancelUpload == null && !_dispatching ? _pick : null,
                      child: Text(t('Choose file', 'Выбрать файл'))),
                ),
              ),
              if (_uploadProgress case final progress?) ...[
                LinearProgressIndicator(value: progress < 1 ? progress : null),
                TextButton(
                    onPressed: () {
                      final cancel = _cancelUpload;
                      if (cancel != null && !cancel.isCompleted)
                        cancel.complete();
                    },
                    child: Text(t('Cancel upload', 'Отменить загрузку'))),
              ],
              DropdownButton<String>(
                value: selected?['id'] as String?,
                isExpanded: true,
                hint: Text(t('Select a package', 'Выберите пакет')),
                items: [
                  for (final row in _packages)
                    DropdownMenuItem(
                        value: row['id'] as String,
                        child: Text(_packageLabel(row),
                            overflow: TextOverflow.ellipsis))
                ],
                onChanged: _dispatching
                    ? null
                    : (id) => setState(() => _packageId = id),
              ),
              if (selected != null) ...[
                Text([
                  (selected['metadata'] as Map)['publisher'],
                  '${((selected['size_bytes'] as num) / (1 << 20)).toStringAsFixed(1)} MiB',
                  _signatureLabel(selected['signature']),
                ].whereType<String>().join(' · ')),
                ExpansionTile(
                  title: Text(t('Package details', 'Подробности пакета')),
                  children: [
                    ListTile(
                      dense: true,
                      title: Text(t('Version', 'Версия')),
                      subtitle: SelectableText(
                          (selected['metadata'] as Map)['version'].toString()),
                    ),
                    SelectableText('SHA-256 ${selected['sha256']}'),
                  ],
                ),
              ],
              for (final row in _jobs.values) _job(row),
              TextField(
                controller: _query,
                onSubmitted: (_) => _findDevices(),
                decoration: InputDecoration(
                    labelText: t('Find computers', 'Найти компьютеры'),
                    suffixIcon: IconButton(
                        onPressed: _finding ? null : () => _findDevices(),
                        icon: const Icon(Icons.search))),
              ),
              if (_targets.isNotEmpty)
                Wrap(spacing: 4, children: [
                  for (final entry in _targets.entries)
                    InputChip(
                        label: Text(entry.value),
                        onDeleted: _dispatching
                            ? null
                            : () => setState(() => _targets.remove(entry.key)))
                ]),
              if (_finding) const LinearProgressIndicator(),
              if (!_finding && _devices.isEmpty)
                Text(t('No matching computers with a ready deployment agent.',
                    'Нет подходящих компьютеров с готовым агентом развёртывания.')),
              for (final row in _devices)
                CheckboxListTile(
                  dense: true,
                  title: Text(row['hostname'] as String),
                  subtitle: Wrap(spacing: 6, children: [
                    TextButton.icon(
                        icon: const Icon(Icons.apps, size: 16),
                        style: TextButton.styleFrom(
                            visualDensity: VisualDensity.compact),
                        onPressed: () => _programs(row, recipes: false),
                        label: Text(t(
                            'Installed software', 'Установленные программы'))),
                    TextButton.icon(
                        icon: const Icon(Icons.rule, size: 16),
                        style: TextButton.styleFrom(
                            visualDensity: VisualDensity.compact),
                        onPressed: () => _programs(row, recipes: true),
                        label:
                            Text(t('Uninstall recipes', 'Рецепты удаления'))),
                  ]),
                  value: _targets.containsKey(row['id']),
                  onChanged: _dispatching
                      ? null
                      : (checked) => setState(() {
                            final id = row['id'] as String;
                            if (checked == true && _targets.length < 25) {
                              _targets[id] = row['hostname'] as String;
                            }
                            if (checked == false) _targets.remove(id);
                          }),
                ),
              if (_moreDevices || _deviceOffset != 0)
                Row(children: [
                  IconButton(
                      onPressed: _finding || _deviceOffset == 0
                          ? null
                          : () => _findDevices(_deviceOffset - 100),
                      tooltip: t('Previous page', 'Предыдущая страница'),
                      icon: const Icon(Icons.chevron_left)),
                  IconButton(
                      onPressed: _finding || !_moreDevices
                          ? null
                          : () => _findDevices(_deviceOffset + 100),
                      tooltip: t('Next page', 'Следующая страница'),
                      icon: const Icon(Icons.chevron_right)),
                ]),
            ])),
        SafeArea(
          top: false,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  Text(t('Selected ${_targets.length} / 25',
                      'Выбрано ${_targets.length} / 25')),
                  FilledButton(
                    onPressed: _dispatching ||
                            _cancelUpload != null ||
                            selected == null ||
                            _targets.isEmpty
                        ? null
                        : _dispatch,
                    child: Text(t('Install', 'Установить')),
                  ),
                ]),
          ),
        ),
      ]),
    );
  }
}
