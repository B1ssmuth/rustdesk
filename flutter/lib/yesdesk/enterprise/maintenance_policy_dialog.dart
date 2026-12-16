import 'package:flutter/material.dart';

import 'windows_admin.dart';

String maintenanceScopeLabel(Map row) =>
    (row['ou_path'] as List?)?.join(' / ') ??
    row['device_id']?.toString() ??
    '—';

String maintenanceTime(Object? value) {
  final date = DateTime.tryParse(value?.toString() ?? '')?.toLocal();
  return date?.toString().split('.').first ?? '—';
}

String maintenanceRevocation(Map row, String Function(String, String) text) => row[
            'revoked_at'] ==
        null
    ? ''
    : '\n${text('Revoked', 'Отозвано')} · ${row['revoked_by'] ?? '—'} · ${maintenanceTime(row['revoked_at'])}';

class MaintenancePolicyDialog extends StatefulWidget {
  const MaintenancePolicyDialog({
    super.key,
    required this.admin,
    required this.text,
  });

  final WindowsAdmin admin;
  final String Function(String, String) text;

  @override
  State<MaintenancePolicyDialog> createState() =>
      _MaintenancePolicyDialogState();
}

class _MaintenancePolicyDialogState extends State<MaintenancePolicyDialog> {
  var _offset = 0;
  late Future<Map> _items = widget.admin.maintenancePolicies(0);
  String? _error;

  String t(String en, String ru) => widget.text(en, ru);

  void _reload(int offset) {
    setState(() {
      _offset = offset;
      _error = null;
      _items = widget.admin.maintenancePolicies(offset);
    });
  }

  Future<void> _add(String kind) async {
    try {
      final catalog = await widget.admin.removalRecipes(0);
      if (!mounted) return;
      final policy = await showDialog<Map<String, dynamic>>(
        context: context,
        builder: (_) => _PolicyApproval(
          kind: kind,
          currentDevice: widget.admin.deviceId,
          scopes: (catalog['scopes'] as List).cast<Map>(),
          text: t,
        ),
      );
      if (!mounted || policy == null) return;
      await widget.admin.approveMaintenancePolicy(policy);
      if (mounted) _reload(0);
    } catch (error) {
      if (mounted) setState(() => _error = windowsAdminError(error, t));
    }
  }

  Future<void> _revoke(Map row) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(t('Revoke policy?', 'Отозвать политику?')),
        content: Text("${row['target']} · ${maintenanceScopeLabel(row)}"),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(t('Cancel', 'Отмена')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: Text(t('Revoke', 'Отозвать')),
          ),
        ],
      ),
    );
    if (!mounted || confirmed != true) return;
    try {
      await widget.admin.revokeMaintenancePolicy(row['id'] as String);
      if (mounted) _reload(_offset);
    } catch (error) {
      if (mounted) setState(() => _error = windowsAdminError(error, t));
    }
  }

  @override
  Widget build(BuildContext context) => FutureBuilder<Map>(
        future: _items,
        builder: (context, snapshot) {
          final page = snapshot.data;
          final rows = (page?['rows'] as List? ?? []).cast<Map>();
          final error = snapshot.hasError
              ? windowsAdminError(snapshot.error!, t)
              : _error;
          return AlertDialog(
            title: Text(t('Maintenance policies', 'Политики обслуживания')),
            content: SizedBox(
              width: 650,
              height: 360,
              child: Column(
                children: [
                  if (error != null) Text(error),
                  if (snapshot.connectionState == ConnectionState.waiting)
                    const LinearProgressIndicator(),
                  if (page != null && rows.isEmpty)
                    Expanded(
                        child: Center(
                            child: Text(t('No maintenance policies.',
                                'Политики обслуживания не созданы.'))))
                  else
                    Expanded(
                      child: ListView(children: [
                        for (final row in rows)
                          ListTile(
                            title: Text(
                              "${row['target']} · ${maintenanceScopeLabel(row)}",
                            ),
                            subtitle: Text(
                              "${row['approved_by']} · ${maintenanceTime(row['created_at'])}\n"
                              "${(row['rule']['operations'] as List?)?.join(', ') ?? row['rule']['sha256']}"
                              "${maintenanceRevocation(row, t)}",
                            ),
                            trailing: row['revoked_at'] != null
                                ? null
                                : TextButton(
                                    onPressed: () => _revoke(row),
                                    child: Text(t('Revoke', 'Отозвать')),
                                  ),
                          ),
                      ]),
                    ),
                ],
              ),
            ),
            actions: [
              if (page != null) ...[
                TextButton(
                  onPressed: () => _add('service'),
                  child: Text(t('Approve service', 'Утвердить службу')),
                ),
                TextButton(
                  onPressed: () => _add('restart'),
                  child: Text(t('Approve restart', 'Утвердить перезапуск')),
                ),
              ],
              if (_offset > 0)
                TextButton(
                  onPressed: () => _reload(_offset - 100),
                  child: Text(t('Previous', 'Назад')),
                ),
              if (page?['has_next'] == true)
                TextButton(
                  onPressed: () => _reload(_offset + 100),
                  child: Text(t('Next', 'Далее')),
                ),
              TextButton(
                onPressed: () => Navigator.pop(context),
                child: Text(t('Close', 'Закрыть')),
              ),
            ],
          );
        },
      );
}

class _PolicyApproval extends StatefulWidget {
  const _PolicyApproval({
    required this.kind,
    required this.currentDevice,
    required this.scopes,
    required this.text,
  });

  final String kind;
  final String? currentDevice;
  final List<Map> scopes;
  final String Function(String, String) text;

  @override
  State<_PolicyApproval> createState() => _PolicyApprovalState();
}

class _PolicyApprovalState extends State<_PolicyApproval> {
  final _operations = <String>{};
  final _digestPattern = RegExp(r'^[a-f0-9]{64}$');
  var _target = '';
  var _sha = '';
  var _argumentsSha = '';
  int? _scope;

  String t(String en, String ru) => widget.text(en, ru);

  @override
  Widget build(BuildContext context) {
    final service = widget.kind == 'service';
    final operations = {
      'service_start': t('Start', 'Запуск'),
      'service_stop': t('Stop', 'Остановка'),
      'service_restart': t('Restart', 'Перезапуск'),
      'service_mode': t('Startup mode', 'Тип запуска'),
    };
    final scope = _scope;
    final valid = scope != null &&
        _target.isNotEmpty &&
        (service
            ? _operations.isNotEmpty
            : _digestPattern.hasMatch(_sha) &&
                (_argumentsSha.isEmpty ||
                    _digestPattern.hasMatch(_argumentsSha)));
    return AlertDialog(
      title: Text(service
          ? t('Approve service operations', 'Утвердить операции службы')
          : t('Approve application restart',
              'Утвердить перезапуск приложения')),
      content: SizedBox(
        width: 540,
        child: SingleChildScrollView(
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            DropdownButton<int>(
              isExpanded: true,
              value: scope,
              hint: Text(t('Scope', 'Область применения')),
              onChanged: (value) => setState(() => _scope = value),
              items: [
                if (widget.currentDevice != null)
                  DropdownMenuItem(
                      value: -1,
                      child: Text(t('Current device', 'Текущее устройство'))),
                for (var index = 0; index < widget.scopes.length; index++)
                  DropdownMenuItem(
                    value: index,
                    child: Text(
                      maintenanceScopeLabel(widget.scopes[index]),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
              ],
            ),
            TextField(
              decoration: InputDecoration(
                labelText: service
                    ? t('Service system name', 'Системное имя службы')
                    : t('Full executable path', 'Полный путь к приложению'),
              ),
              onChanged: (value) => setState(() => _target = value.trim()),
            ),
            if (service)
              for (final operation in operations.entries)
                CheckboxListTile(
                  title: Text(operation.value),
                  value: _operations.contains(operation.key),
                  onChanged: (checked) => setState(() {
                    if (checked == true) {
                      _operations.add(operation.key);
                    } else {
                      _operations.remove(operation.key);
                    }
                  }),
                )
            else ...[
              TextField(
                decoration: InputDecoration(
                    labelText: t('Verified executable SHA-256',
                        'Проверенный SHA-256 приложения')),
                onChanged: (value) =>
                    setState(() => _sha = value.trim().toLowerCase()),
              ),
              TextField(
                decoration: InputDecoration(
                  labelText: t('Approved arguments SHA-256',
                      'SHA-256 утверждённых аргументов'),
                  helperText: t(
                      'Leave blank to require a launch without arguments.',
                      'Пустое поле разрешает запуск без аргументов.'),
                ),
                onChanged: (value) =>
                    setState(() => _argumentsSha = value.trim().toLowerCase()),
              ),
            ],
          ]),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(t('Cancel', 'Отмена')),
        ),
        FilledButton(
          onPressed: !valid
              ? null
              : () => Navigator.pop(context, <String, dynamic>{
                    'kind': widget.kind,
                    'target': _target,
                    if (scope == -1)
                      'device_id': widget.currentDevice
                    else
                      'ou_path': widget.scopes[scope]['ou_path'],
                    if (service)
                      'operations': _operations.toList()
                    else ...{
                      'sha256': _sha,
                      if (_argumentsSha.isNotEmpty)
                        'args_sha256': _argumentsSha,
                    },
                  }),
          child: Text(t('Approve', 'Утвердить')),
        ),
      ],
    );
  }
}
