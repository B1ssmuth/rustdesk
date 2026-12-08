import 'dart:convert';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../date_time.dart';
import 'managed_workspace.dart' show WorkspaceApi;
import 'windows_admin.dart';

class WindowsDeployment extends StatefulWidget {
  const WindowsDeployment({
    super.key,
    required this.computers,
    required this.request,
    required this.text,
  });

  final List<String> computers;
  final WorkspaceApi request;
  final String Function(String, String) text;

  @override
  State<WindowsDeployment> createState() => _WindowsDeploymentState();
}

class _WindowsDeploymentState extends State<WindowsDeployment> {
  String _provider = 'gpo';
  Map? _plan;
  bool _busy = false;
  String? _error;

  String t(String en, String ru) => widget.text(en, ru);

  Future<void> _refresh() async {
    setState(() {
      _busy = true;
      _error = null;
      _plan = null;
    });
    try {
      final result = await widget.request(
          '/v2/workspace/windows/deployment-plan',
          method: 'POST',
          query: {'provider': _provider},
          body: {'computers': widget.computers});
      if (mounted) setState(() => _plan = result as Map);
    } catch (error) {
      if (mounted) setState(() => _error = error.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _save(Map plan) async {
    setState(() => _busy = true);
    try {
      final path = await FilePicker.platform.saveFile(
        fileName: 'yesdesk-${plan['version']}-${plan['provider']}.json',
        type: FileType.custom,
        allowedExtensions: ['json'],
      );
      if (path == null) return;
      final targets = (plan['targets'] as List).cast<Map>();
      await File(path).writeAsString(
          const JsonEncoder.withIndent('  ').convert({
            'version': plan['version'],
            'provider': plan['provider'],
            'targets': [
              for (final target in targets) {'host': target['host']},
            ],
          }),
          flush: true);
    } catch (error) {
      if (mounted) setState(() => _error = error.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _status(Map row, Map plan) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final result = await WindowsAdmin(row['ad_id'] as String, widget.request)
          .run('deployment_status', 'yesdesk-windows-deployment.ps1');
      if (!mounted) return;
      final report = result['report'] as Map?;
      final matches = report != null &&
          report['host'] == row['host'] &&
          report['version'] == plan['version'] &&
          report['provider'] == plan['provider'];
      final state = matches ? report['state'] : null;
      final label = switch (state) {
        'installing' => t('Installation started', 'Установка запущена'),
        'inventory_accepted' => t('Installation complete, inventory accepted',
            'Установка завершена, инвентаризация принята'),
        'failed' => t('Installation failed', 'Ошибка установки'),
        _ => t('No target report for this package and provider',
            'На ПК нет отчёта для этой версии и поставщика'),
      };
      await showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text('${row['host']}'),
          content: Text(matches
              ? '$label\n${formatYesDeskTime(report['observed_at'], seconds: true)}'
              : label),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(t('Close', 'Закрыть')),
            ),
          ],
        ),
      );
    } catch (error) {
      if (mounted) setState(() => _error = error.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final plan = _plan;
    final targets = (plan?['targets'] as List?)?.cast<Map>() ?? [];
    return AlertDialog(
      title: Text(t('Deployment plan', 'План развёртывания')),
      content: SizedBox(
        width: 650,
        height: 360,
        child:
            Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          DropdownButton<String>(
            value: _provider,
            onChanged: _busy
                ? null
                : (value) => setState(() {
                      _provider = value!;
                      _plan = null;
                      _error = null;
                    }),
            items: const [
              DropdownMenuItem(value: 'gpo', child: Text('GPO')),
              DropdownMenuItem(
                  value: 'ksc', child: Text('Kaspersky Security Center')),
            ],
          ),
          Text('${t('Selected computers', 'Выбрано компьютеров')} '
              '· ${widget.computers.length}'),
          if (_busy) const LinearProgressIndicator(),
          if (_error case final String error)
            SelectableText(error, maxLines: 5),
          Expanded(
              child: ListView.builder(
            itemCount: targets.length,
            itemBuilder: (_, index) {
              final row = targets[index];
              final status = row['online'] == true
                  ? t('Agent reporting', 'Агент на связи')
                  : row['registered'] == true
                      ? t('Registered, offline',
                          'Агент зарегистрирован, нет связи')
                      : t('Awaiting registration', 'Ожидается регистрация');
              final upToDate = row['online'] == true &&
                  row['client_version'] == plan?['version'] &&
                  row['agent_version'] == plan?['version'];
              return ListTile(
                dense: true,
                title: Text('${row['host']} · $status'),
                subtitle: Text(
                  'Client ${row['client_version'] ?? '—'} · Agent ${row['agent_version'] ?? '—'}'
                  ' · ${formatYesDeskTime(row['last_heartbeat'], seconds: true)}',
                ),
                onTap: _busy ? null : () => _status(row, plan!),
                trailing: upToDate
                    ? Tooltip(
                        message: t('Target versions reported',
                            'Целевые версии подтверждены'),
                        child: const Icon(Icons.check))
                    : null,
              );
            },
          )),
        ]),
      ),
      actions: [
        TextButton(
            onPressed: _busy ? null : _refresh,
            child: Text(t('Check versions and registration',
                'Проверить версии и регистрацию'))),
        FilledButton(
            onPressed: _busy || plan == null ? null : () => _save(plan),
            child: Text(t('Export plan', 'Экспорт плана'))),
        TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(t('Close', 'Закрыть'))),
      ],
    );
  }
}
