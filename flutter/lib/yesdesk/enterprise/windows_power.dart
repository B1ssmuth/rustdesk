import 'package:flutter/material.dart';

import 'windows_admin.dart';

class WindowsPower extends StatefulWidget {
  const WindowsPower(
      {super.key, required this.admin, required this.text, this.serverWarning});

  final String? serverWarning;
  final WindowsAdmin admin;
  final String Function(String, String) text;

  @override
  State<WindowsPower> createState() => _WindowsPowerState();
}

class _WindowsPowerState extends State<WindowsPower> {
  late Future<Map> _status = widget.admin.agentStatus();
  String? _notice;
  String? _jobId;
  bool _busy = false;

  String t(String en, String ru) => widget.text(en, ru);

  Future<void> _confirm(bool restart, {required bool customDelay}) async {
    if (_busy || _jobId != null) return;
    final action =
        restart ? t('Restart', 'Перезагрузить') : t('Shut down', 'Выключить');
    var delay = 45;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          title: Text(action),
          content: Column(mainAxisSize: MainAxisSize.min, children: [
            if (widget.serverWarning != null) Text(widget.serverWarning!),
            Text(t(
              'Windows will warn the user. Open work may be interrupted.',
              'Windows предупредит пользователя. Работа на компьютере может быть прервана.',
            )),
            if (customDelay)
              DropdownButton<int>(
                value: delay,
                onChanged: (value) => update(() => delay = value!),
                items: [
                  for (final seconds in [30, 45, 60, 120, 180, 300])
                    DropdownMenuItem(
                      value: seconds,
                      child: Text(t('Delay $seconds s', 'Задержка $seconds с')),
                    ),
                ],
              ),
          ]),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(context, false),
                child: Text(t('Cancel', 'Отмена'))),
            FilledButton(
                onPressed: () => Navigator.pop(context, true),
                child: Text(action)),
          ],
        ),
      ),
    );
    if (!mounted || confirmed != true || _busy) return;
    setState(() {
      _busy = true;
      _notice = null;
    });
    try {
      final result = await widget.admin.run(
          restart ? 'power_restart' : 'power_shutdown',
          '',
          {if (customDelay) 'seconds': delay});
      if (mounted) {
        setState(() {
          _jobId = result['restart_observed'] == true
              ? null
              : result['job_id'] as String?;
          _notice = result['restart_observed'] == true
              ? t('Restart confirmed by Windows boot time.',
                  'Перезагрузка подтверждена новым временем загрузки.')
              : t('Windows scheduled the operation. Refresh to check the result.',
                  'Windows запланировала операцию. Обновите состояние, чтобы проверить результат.');
        });
      }
    } catch (error) {
      if (mounted) setState(() => _notice = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _lock() async {
    if (_busy || _jobId != null) return;
    setState(() {
      _busy = true;
      _notice = null;
    });
    try {
      final result = await widget.admin
          .read('diagnostics', '', () => mounted, {'category': 'sessions'});
      if (!mounted) return;
      final sessions = [
        for (final row in windowsResultRows(result))
          if (row['target'] is String &&
              row['values'] is Map &&
              row['values']['state'] == 'active' &&
              ['console', 'rdp'].contains(row['values']['transport']))
            row,
      ];
      if (sessions.isEmpty) {
        setState(() => _notice = t('No active Windows session to lock.',
            'Нет активного сеанса Windows для блокировки.'));
        return;
      }
      Map? target = sessions.length == 1 ? sessions.single : null;
      final selected = await showDialog<Map>(
        context: context,
        builder: (context) => StatefulBuilder(
          builder: (context, update) => AlertDialog(
            title:
                Text(t('Lock Windows session', 'Заблокировать сеанс Windows')),
            content: DropdownButton<Map>(
              isExpanded: true,
              value: target,
              hint: Text(t('Select a session', 'Выберите сеанс')),
              items: [
                for (final row in sessions)
                  DropdownMenuItem(
                    value: row,
                    child: Text(
                      "${row['values']['username']} · ${row['values']['transport']} · #${row['values']['session_id']}",
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
              ],
              onChanged: (value) => update(() => target = value),
            ),
            actions: [
              TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: Text(t('Cancel', 'Отмена'))),
              FilledButton(
                onPressed: target == null
                    ? null
                    : () => Navigator.pop(context, target),
                child: Text(t('Lock', 'Заблокировать')),
              ),
            ],
          ),
        ),
      );
      if (!mounted || selected == null) return;
      final locked = await widget.admin.run('session_lock', '', {
        'session': selected['values']['session_id'],
        'target': selected['target'],
      });
      if (mounted)
        setState(() => _notice = locked['changed'] == true
            ? t('Windows confirmed the session lock.',
                'Windows подтвердила блокировку сеанса.')
            : t('Windows did not confirm the result.',
                'Windows не подтвердила результат.'));
    } catch (error) {
      if (mounted) setState(() => _notice = windowsAdminError(error, t));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _refresh() async {
    final jobId = _jobId;
    setState(() {
      _status = widget.admin.agentStatus();
      _busy = jobId != null;
    });
    if (jobId == null) return;
    try {
      final status = await widget.admin.powerStatus(jobId);
      if (!mounted) return;
      final state = status['state'];
      setState(() {
        if (state == 'completed' &&
            (status['result'] as Map?)?['restart_observed'] == true) {
          _jobId = null;
          _notice = t('Restart confirmed by Windows boot time.',
              'Перезагрузка подтверждена новым временем загрузки.');
        } else if (state == 'unconfirmed' ||
            state == 'failed' ||
            state == 'expired') {
          _jobId = null;
          _notice = t('Windows did not confirm the result.',
              'Windows не подтвердила результат.');
        } else {
          _notice = t('Awaiting confirmation from Windows.',
              'Ожидается подтверждение от Windows.');
        }
      });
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
                    onPressed: _busy ? null : _refresh,
                    icon: const Icon(Icons.refresh),
                  ),
                  if (info?['status'] == 'ready' && info?['power'] != true)
                    Text(t('Power actions disabled by Management policy',
                        'Управление питанием отключено политикой Management')),
                  if (info?['power'] == true)
                    for (final restart in [true, false])
                      TextButton(
                        onPressed: _busy || _jobId != null
                            ? null
                            : () => _confirm(restart,
                                customDelay: info?['power_delay'] == true),
                        child: Text(restart
                            ? t('Restart', 'Перезагрузить')
                            : t('Shut down', 'Выключить')),
                      ),
                  if (info?['session_lock'] == true)
                    TextButton(
                      onPressed: _busy || _jobId != null ? null : _lock,
                      child: Text(t('Lock', 'Заблокировать')),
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
