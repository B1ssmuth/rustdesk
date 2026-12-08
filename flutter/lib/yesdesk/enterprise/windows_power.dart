import 'package:flutter/material.dart';

import 'windows_admin.dart';

class WindowsPower extends StatefulWidget {
  const WindowsPower({super.key, required this.admin, required this.text});

  final WindowsAdmin admin;
  final String Function(String, String) text;

  @override
  State<WindowsPower> createState() => _WindowsPowerState();
}

class _WindowsPowerState extends State<WindowsPower> {
  late Future<Map> _status = widget.admin.agentStatus();
  String? _notice;
  bool _busy = false;

  String t(String en, String ru) => widget.text(en, ru);

  Future<void> _confirm(bool restart) async {
    if (_busy) return;
    final action =
        restart ? t('Restart', 'Перезагрузить') : t('Shut down', 'Выключить');
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(action),
        content: Text(t(
            'Windows will warn the user. Open work may be interrupted.',
            'Windows предупредит пользователя. Работа на компьютере может быть прервана.')),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: Text(t('Cancel', 'Отмена'))),
          FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(action)),
        ],
      ),
    );
    if (!mounted || confirmed != true || _busy) return;
    setState(() {
      _busy = true;
      _notice = null;
    });
    try {
      await widget.admin.run(restart ? 'power_restart' : 'power_shutdown', '');
      if (mounted) {
        setState(() => _notice = t(
            'Windows accepted the request. Completion is tracked in the audit log.',
            'Windows приняла запрос. Подтверждение результата отражается в аудите.'));
      }
    } catch (error) {
      if (mounted) setState(() => _notice = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => FutureBuilder<Map>(
        future: _status,
        builder: (_, state) {
          if (state.connectionState == ConnectionState.waiting) {
            return const LinearProgressIndicator();
          }
          final info = state.data;
          final label = switch (info?['status']) {
            'ready' => t('Agent online', 'Агент на связи'),
            'offline' => t('Agent offline', 'Агент не в сети'),
            'unsupported' =>
              t('Agent update required', 'Требуется обновление агента'),
            'uninstalled' => t('Agent not installed', 'Агент не установлен'),
            _ => t('Could not check the agent', 'Не удалось проверить агента'),
          };
          return Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Wrap(
                crossAxisAlignment: WrapCrossAlignment.center,
                spacing: 8,
                children: [
                  Text(label),
                  IconButton(
                    tooltip:
                        t('Refresh agent status', 'Обновить состояние агента'),
                    onPressed: _busy
                        ? null
                        : () => setState(
                            () => _status = widget.admin.agentStatus()),
                    icon: const Icon(Icons.refresh),
                  ),
                  for (final restart in [true, false])
                    Tooltip(
                      message: info?['status'] != 'ready'
                          ? t('The agent is unavailable', 'Агент недоступен')
                          : info?['power'] != true
                              ? t('Disabled by Management policy',
                                  'Запрещено политикой Management')
                              : t('Requires confirmation',
                                  'Требуется подтверждение'),
                      child: TextButton(
                        onPressed: _busy || info?['power'] != true
                            ? null
                            : () => _confirm(restart),
                        child: Text(restart
                            ? t('Restart', 'Перезагрузить')
                            : t('Shut down', 'Выключить')),
                      ),
                    ),
                ],
              ),
              if (_busy) const LinearProgressIndicator(),
              if (_notice != null) Text(_notice!),
            ],
          );
        },
      );
}
