import 'package:flutter/material.dart';

import '../date_time.dart';
import 'windows_admin.dart';

String softwareRemovalOutcome(
    Object? state, Map result, String Function(String, String) t,
    {bool installing = false}) {
  final label = switch (state) {
    'queued' => t('Queued', 'В очереди'),
    'running' => t('Running', 'Выполняется'),
    'scheduled' => t('Waiting for refreshed inventory',
        'Ожидается обновлённая инвентаризация'),
    'completed' when installing => t('Installation confirmed by inventory',
        'Установка подтверждена инвентаризацией'),
    'completed' => t('Removal confirmed by inventory',
        'Удаление подтверждено инвентаризацией'),
    'cancelled' => t('Cancelled', 'Отменено'),
    'expired' => t('Expired', 'Срок задания истёк'),
    'failed' when installing =>
      t('Installation failed', 'Установка завершилась ошибкой'),
    'failed' => t('Removal failed', 'Удаление завершилось ошибкой'),
    _ when installing =>
      t('Installation unconfirmed', 'Установка не подтверждена'),
    _ => t('Removal unconfirmed', 'Удаление не подтверждено'),
  };
  return [
    label,
    if (result['timed_out'] == true)
      t('Installer exceeded its wait limit',
          'Истекло время ожидания установщика'),
    if (result['exit_code'] != null)
      t("Installer code ${result['exit_code']}",
          "Код установщика ${result['exit_code']}"),
    if (result['code'] case final String code)
      windowsAdminError(WindowsAdminFailure(code), t),
    if (result['reboot_required'] == true)
      t('Restart required', 'Требуется перезагрузка'),
  ].whereType<String>().join(' · ');
}

class WindowsSoftwareHistory extends StatefulWidget {
  const WindowsSoftwareHistory(
      {super.key, required this.admin, required this.text});

  final WindowsAdmin admin;
  final String Function(String, String) text;

  @override
  State<WindowsSoftwareHistory> createState() => _WindowsSoftwareHistoryState();
}

class _WindowsSoftwareHistoryState extends State<WindowsSoftwareHistory> {
  int _offset = 0;
  late Future<Map> _data = widget.admin.softwareHistory(_offset);

  String t(String en, String ru) => widget.text(en, ru);

  void _load(int offset) => setState(() {
        _offset = offset;
        _data = widget.admin.softwareHistory(offset);
      });

  @override
  Widget build(BuildContext context) => AlertDialog(
        title: Text(t('Software operation history', 'История операций с ПО')),
        content: SizedBox(
          width: 580,
          height: 400,
          child: FutureBuilder<Map>(
            future: _data,
            builder: (context, snapshot) {
              if (snapshot.connectionState == ConnectionState.waiting) {
                return const Center(child: CircularProgressIndicator());
              }
              if (snapshot.hasError) {
                return Text(windowsAdminError(snapshot.error!, t) ?? '');
              }
              final rows = (snapshot.data?['rows'] as List? ?? [])
                  .whereType<Map>()
                  .toList();
              return Column(children: [
                Expanded(
                  child: rows.isEmpty
                      ? Center(
                          child: Text(t('No software jobs',
                              'Заданий по управлению ПО пока нет')))
                      : ListView.builder(
                          itemCount: rows.length,
                          itemBuilder: (_, index) {
                            final row = rows[index];
                            final product = row['product'] as Map? ?? {};
                            return ListTile(
                              dense: true,
                              title: Text([
                                product['name'],
                                product['version'],
                                product['kind']?.toString().toUpperCase()
                              ].whereType<String>().join(' · ')),
                              subtitle: Text([
                                formatYesDeskTime(row['created_at'],
                                    seconds: true),
                                row['username'],
                                softwareRemovalOutcome(row['state'],
                                    row['result'] as Map? ?? {}, t,
                                    installing:
                                        row['operation'] == 'software_install'),
                              ].whereType<String>().join(' · ')),
                            );
                          }),
                ),
                Row(mainAxisAlignment: MainAxisAlignment.end, children: [
                  IconButton(
                    tooltip: t('Previous page', 'Предыдущая страница'),
                    onPressed: _offset == 0 ? null : () => _load(_offset - 50),
                    icon: const Icon(Icons.chevron_left),
                  ),
                  IconButton(
                    tooltip: t('Next page', 'Следующая страница'),
                    onPressed: snapshot.data?['more'] == true
                        ? () => _load(_offset + 50)
                        : null,
                    icon: const Icon(Icons.chevron_right),
                  ),
                ]),
              ]);
            },
          ),
        ),
        actions: [
          TextButton(
              onPressed: () => _load(_offset),
              child: Text(t('Refresh', 'Обновить'))),
          TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(t('Close', 'Закрыть'))),
        ],
      );
}
