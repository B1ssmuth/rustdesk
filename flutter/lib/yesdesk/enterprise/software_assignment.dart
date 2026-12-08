import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../date_time.dart';
import 'corporate_session.dart';
import 'managed_workspace.dart' show WorkspaceApi;

String softwareError(Object error) => error is CorporateApiError
    ? 'Management · HTTP ${error.statusCode}${error.detail == null ? '' : ' · ${error.detail}'}'
    : error.toString();

class SoftwareAssignment extends StatefulWidget {
  const SoftwareAssignment({
    super.key,
    required this.api,
    required this.text,
    required this.package,
    required this.scopes,
    required this.action,
    this.computer,
  });

  final WorkspaceApi api;
  final String Function(String, String) text;
  final Map package;
  final List<Map> scopes;
  final String action;
  final String? computer;

  @override
  State<SoftwareAssignment> createState() => _SoftwareAssignmentState();
}

class _SoftwareAssignmentState extends State<SoftwareAssignment> {
  late final Set<String> _selected = {
    if (widget.computer case final String id) id
  };
  late bool _explicit = widget.computer != null;
  late String? _scope = widget.scopes.firstOrNull?['id'] as String?;
  final _hotel = TextEditingController();
  final _ou = TextEditingController();
  Map? _preview;
  List<Map> _targets = [];
  bool _busy = false;
  String? _error;

  String t(String en, String ru) => widget.text(en, ru);

  @override
  void dispose() {
    _hotel.dispose();
    _ou.dispose();
    super.dispose();
  }

  Map<String, dynamic> get _selection => {
        'package': widget.package['id'],
        'scope': _scope,
        'action': widget.action,
        'computers': _selected.toList(),
        if (_hotel.text.trim().isNotEmpty) 'hotel': _hotel.text.trim(),
        'ou': _ou.text
            .split('/')
            .map((part) => part.trim())
            .where((part) => part.isNotEmpty)
            .toList(),
      };

  Future<void> _load({bool confirm = false}) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final result = await widget.api(
        confirm ? '/v2/software/jobs' : '/v2/software/preview',
        method: 'POST',
        body: {
          ..._selection,
          if (confirm) 'fingerprint': _preview!['fingerprint'],
        },
      ) as Map;
      if (!mounted) return;
      if (confirm) {
        Navigator.pop(context, result);
      } else {
        setState(() {
          _preview = result;
          _targets = (result['targets'] as List).cast<Map>();
        });
      }
    } catch (error) {
      if (mounted)
        setState(() {
          _preview = null;
          _error = softwareError(error);
        });
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final preview = _preview;
    return AlertDialog(
      title: Text(
          '${widget.package['msi_name'] ?? widget.package['original_name']}'
          ' · ${widget.package['version']} · ${widget.package['architecture']}'),
      content: SizedBox(
        width: 720,
        height: 500,
        child:
            Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          DropdownButton<String>(
            value: _scope,
            isExpanded: true,
            hint: Text(t('No configured scopes', 'Области GPO не настроены')),
            items: [
              for (final scope in widget.scopes)
                DropdownMenuItem(
                  value: scope['id'] as String,
                  child: Text(
                      '${scope['label']}${scope['pilot'] == true ? ' · ${t('pilot', 'пилот')}' : ''}'),
                ),
            ],
            onChanged: _busy
                ? null
                : (value) => setState(() {
                      _scope = value;
                      _preview = null;
                      _targets = [];
                      _explicit = widget.computer != null;
                      _selected
                        ..clear()
                        ..addAll(
                            [if (widget.computer case final String id) id]);
                    }),
          ),
          Row(children: [
            Expanded(
                child: TextField(
              controller: _hotel,
              enabled: !_busy,
              decoration: InputDecoration(labelText: t('Hotel', 'Отель')),
              onChanged: (_) => setState(() => _preview = null),
            )),
            const SizedBox(width: 12),
            Expanded(
                child: TextField(
              controller: _ou,
              enabled: !_busy,
              decoration: InputDecoration(
                  labelText:
                      t('OU path (separate with /)', 'Путь OU (через /)')),
              onChanged: (_) => setState(() => _preview = null),
            )),
          ]),
          if (_busy) const LinearProgressIndicator(),
          if (_error case final String error) SelectableText(error),
          if (preview != null) ...[
            SelectableText(
                '${preview['gpo_name']} · ${preview['gpo']}\n${preview['unc']}'),
            Text(
                '${t('Selected', 'Выбрано')} ${_targets.length} / ${preview['group_count']}'),
            if (preview['upgrade_from'] case final String previous)
              Text(
                  '${t('Previous approved version', 'Предыдущая утверждённая версия')} · $previous'),
            if (preview['exact'] != true)
              Text(t(
                  'Use a dedicated AD group with exactly these computers before confirming.',
                  'Перед подтверждением подготовьте отдельную группу AD с этим составом.')),
          ],
          Expanded(
              child: ListView.builder(
            itemCount: _targets.length,
            itemBuilder: (_, index) {
              final row = _targets[index];
              final path = (row['ou_path'] as List).join(' / ');
              final id = row['ad_id'] as String;
              return CheckboxListTile(
                value: !_explicit || _selected.contains(id),
                dense: true,
                onChanged: _busy || widget.computer != null
                    ? null
                    : (checked) {
                        setState(() {
                          if (!_explicit) {
                            _explicit = true;
                            _selected.addAll(
                                _targets.map((row) => row['ad_id'] as String));
                          }
                          if (checked == true) {
                            _selected.add(id);
                          } else {
                            _selected.remove(id);
                          }
                          _preview = null;
                        });
                      },
                title: Text('${row['hostname']} · ${row['host']}'),
                subtitle: Text('${row['hotel']} · $path'
                    ' · ${row['registered'] == true ? (row['online'] == true ? t('online', 'на связи') : t('offline', 'нет связи')) : t('no agent', 'без агента')}'
                    ' · ${formatYesDeskTime(row['last_heartbeat'], seconds: true)}'
                    ' · ${t('Installed', 'Установлено')} ${row['installed_version'] ?? '—'}'),
              );
            },
          )),
        ]),
      ),
      actions: [
        if (preview != null)
          TextButton(
            onPressed: () => Clipboard.setData(
                ClipboardData(text: preview['unc'] as String)),
            child: Text(t('Copy UNC', 'Копировать UNC')),
          ),
        if (_explicit && widget.computer == null)
          TextButton(
            onPressed: _busy
                ? null
                : () => setState(() {
                      _explicit = false;
                      _selected.clear();
                      _preview = null;
                    }),
            child: Text(t('Entire group', 'Вся группа')),
          ),
        TextButton(
          onPressed: _busy || _scope == null || (_explicit && _selected.isEmpty)
              ? null
              : () => _load(),
          child: Text(t('Preview', 'Предпросмотр')),
        ),
        FilledButton(
          onPressed: _busy || preview?['exact'] != true
              ? null
              : () => _load(confirm: true),
          child: Text(t('Confirm deployment', 'Подтвердить задание')),
        ),
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(t('Cancel', 'Отмена')),
        ),
      ],
    );
  }
}
