import 'dart:async';
import 'dart:io';
import 'package:flutter/material.dart';
import '../date_time.dart';
import '../rdp/shadow.dart';
import 'managed_workspace.dart' show WorkspaceApi;
import 'windows_admin.dart';

typedef RdsText = String Function(String, String);

class RdsManagement extends StatefulWidget {
  const RdsManagement(this.api, this.text, {super.key});
  final WorkspaceApi api;
  final RdsText text;
  @override
  State<RdsManagement> createState() => _Management();
}

class _Management extends State<RdsManagement> {
  String t(String en, String ru) => widget.text(en, ru);
  String query = '';
  List rows = [], hotels = [];
  bool busy = false;
  String? error;
  @override
  void initState() {
    super.initState();
    load();
  }

  Future<void> load([Map? row, Map<String, dynamic>? approval]) async {
    if (busy) return;
    setState(() {
      busy = true;
      error = null;
    });
    try {
      if (row != null) {
        await widget.api('/v2/rds/${row['ad_id']}',
            method: approval == null ? 'DELETE' : 'PUT', body: approval);
      }
      final data = await widget.api('/v2/rds', query: {'q': query.trim()});
      rows = data['rows'];
      hotels = data['hotels'];
    } catch (_) {
      error = t('Check permissions, AD identity and hotel.',
          'Проверьте права, идентичность в AD и отель.');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> edit(Map row, bool revoke) async {
    String? hotel = hotels.contains(row['hotel']) ? row['hotel'] : null;
    String name = row['display_name'] ?? '';
    final ok = await showDialog<bool>(
        context: context,
        builder: (ctx) => StatefulBuilder(
            builder: (ctx, update) => AlertDialog(
                    title: Text(row['fqdn']),
                    content: SingleChildScrollView(
                        child:
                            Column(mainAxisSize: MainAxisSize.min, children: [
                      if (revoke)
                        Text(t('Revoke RDS access?', 'Отозвать допуск RDS?'))
                      else ...[
                        TextFormField(
                            initialValue: name,
                            onChanged: (v) => name = v,
                            maxLength: 128,
                            decoration: InputDecoration(
                                labelText: t(
                                    'Display name', 'Отображаемое название'))),
                        DropdownButton<String>(
                            value: hotel,
                            isExpanded: true,
                            hint: Text(t('Hotel', 'Отель')),
                            items: [
                              for (final h in hotels)
                                DropdownMenuItem(
                                    value: h as String,
                                    child: Text(h,
                                        overflow: TextOverflow.ellipsis))
                            ],
                            onChanged: (v) => update(() => hotel = v))
                      ]
                    ])),
                    actions: [
                      TextButton(
                          onPressed: () => Navigator.pop(ctx),
                          child: Text(t('Cancel', 'Отмена'))),
                      FilledButton(
                          onPressed: !revoke && hotel == null
                              ? null
                              : () => Navigator.pop(ctx, true),
                          child: Text(t('Confirm', 'Подтвердить')))
                    ])));
    if (ok == true && mounted) {
      await load(row, revoke ? null : {'display_name': name, 'hotel': hotel});
    }
  }

  String status(dynamic value) => switch (value) {
        'install' => t('Awaiting installation', 'Ожидает установки'),
        'verify' => t('Awaiting identity', 'Ожидает проверки идентичности'),
        'online' => t('Online', 'На связи'),
        'offline' => t('Offline', 'Не в сети'),
        'revoked' => t('Revoked', 'Доступ отозван'),
        'failed' => t('Verification failed', 'Ошибка проверки'),
        _ => t('AD candidate', 'Объект AD')
      };
  @override
  Widget build(BuildContext context) => AlertDialog(
          title: Text(t('Manage RDS', 'Управление RDS')),
          content: SizedBox(
              width: 740,
              height: 500,
              child: Column(children: [
                TextField(
                    onChanged: (v) => query = v,
                    onSubmitted: (_) => load(),
                    decoration: InputDecoration(
                        labelText: t('Search AD by name or FQDN',
                            'Поиск в AD по имени или FQDN'),
                        suffixIcon: IconButton(
                            onPressed: busy ? null : () => load(),
                            icon: const Icon(Icons.search)))),
                if (busy) const LinearProgressIndicator(),
                if (error != null) Text(error!),
                if (!busy && rows.isEmpty)
                  Text(t('No hosts found', 'Нет серверов')),
                Expanded(
                    child: ListView.builder(
                        itemCount: rows.length,
                        itemBuilder: (_, i) {
                          final r = rows[i] as Map;
                          return ListTile(
                              title: Text(
                                  "${r['hostname'] ?? '—'} · ${r['fqdn']} · ${r['hotel'] ?? ''}"),
                              subtitle: Text(
                                  "${r['operating_system'] ?? '—'} · ${(r['ou_path'] as List?)?.join('/') ?? ''}\n${status(r['status'])} · Agent ${r['agent_registered'] == true ? '✓' : '—'} · Client ${r['client_registered'] == true ? '✓' : '—'}"),
                              trailing: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    IconButton(
                                        tooltip: t('Add or edit',
                                            'Добавить или изменить'),
                                        icon: Icon(r['approved'] == true
                                            ? Icons.edit
                                            : Icons.add),
                                        onPressed:
                                            busy ? null : () => edit(r, false)),
                                    if (r['approved'] == true)
                                      IconButton(
                                          tooltip: t('Revoke', 'Отозвать'),
                                          icon: const Icon(Icons.block),
                                          onPressed:
                                              busy ? null : () => edit(r, true))
                                  ]));
                        }))
              ])),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(context),
                child: Text(t('Close', 'Закрыть')))
          ]);
}

class RdsSessions extends StatefulWidget {
  const RdsSessions(
      {super.key,
      required this.admin,
      required this.text,
      required this.manager,
      required this.login,
      required this.fqdn,
      required this.active});
  final WindowsAdmin admin;
  final RdsText text;
  final bool manager, active;
  final String login, fqdn;
  @override
  State<RdsSessions> createState() => _Sessions();
}

class _Sessions extends State<RdsSessions> with AutomaticKeepAliveClientMixin {
  @override
  bool get wantKeepAlive => true;
  String t(String en, String ru) => widget.text(en, ru);
  String get path => '/v2/rds/${widget.admin.deviceId}';
  final scroll = ScrollController();
  String query = '', filter = 'all', sort = 'username';
  String? selected, notice;
  bool busy = false, loading = false, ascending = true;
  Map data = {};
  Timer? timer;
  List<Map> get rows => (data['rows'] as List? ?? []).cast<Map>();
  @override
  void initState() {
    super.initState();
    load();
    timer = Timer.periodic(const Duration(seconds: 30), (_) {
      if (widget.active && !busy) load();
    });
  }

  @override
  void dispose() {
    timer?.cancel();
    scroll.dispose();
    super.dispose();
  }

  Future<void> load() async {
    if (!widget.active || loading) return;
    setState(() => loading = true);
    try {
      data = await widget.admin.request('$path/sessions') as Map;
      if (!rows.any((r) => r['session_target'] == selected)) selected = null;
    } catch (_) {
      data = {};
      notice = t('Verify access and Agent connectivity.',
          'Проверьте права и связь с агентом.');
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  @override
  void didUpdateWidget(RdsSessions old) {
    super.didUpdateWidget(old);
    if (widget.active && !old.active) load();
  }

  String label(String key) => switch (key) {
        'active' => t('Active', 'Активен'),
        'locked' => t('Locked', 'Заблокирован'),
        'disconnected' => t('Disconnected', 'Отключён'),
        'connected' => t('Connected', 'Подключён'),
        'all' => t('All', 'Все'),
        'view' => t('View', 'Просмотр'),
        'control' => t('Control', 'Управление'),
        'session_notify' => t('Notify', 'Уведомить'),
        'session_disconnect' => t('Disconnect', 'Отключить'),
        'session_logoff' => t('Sign out', 'Завершить сеанс'),
        'details' => t('Details', 'Подробнее'),
        _ => t('Other', 'Прочее')
      };
  Future<void> shadow(Map row, String mode) async {
    final api = widget.admin.request;
    final base = '$path/shadow';
    final host = widget.fqdn;
    shadowArguments(host, row['session_id'], mode);
    try {
      await InternetAddress.lookup(host).timeout(const Duration(seconds: 5));
    } on Exception {
      notice = t('Host lookup failed. Check VPN and corporate DNS.',
          'Не удалось найти сервер. Проверьте VPN и корпоративный DNS.');
      return;
    }
    if (!mounted || !widget.active) return;
    final login = ShadowLogin();
    try {
      if (!login.prompt(widget.login, host)) return;
      if (!mounted || !widget.active) return;
      final intent = await api(base,
          method: 'POST',
          body: {'target': row['session_target'], 'mode': mode});
      final uri = "$base/${intent['id']}";
      final check = await widget.admin.read('diagnostics', '',
          () => mounted && widget.active, {'category': 'sessions'});
      final auth = await api('$uri/authorize',
          method: 'POST', query: {'job': check['job_id'] as String});
      Future<void> report(String stage) async {
        try {
          await api('$uri/$stage', method: 'POST');
        } catch (_) {
          if (mounted) {
            setState(() => notice = t('Launch audit unavailable',
                'Не удалось передать событие запуска'));
          }
        }
      }

      late Future<int> exit;
      try {
        if (!mounted ||
            !widget.active ||
            auth['fqdn'] != host ||
            auth['session'] != row['session_id'] ||
            auth['mode'] != mode) throw const FormatException();
        exit = login.start(host, auth['session'], mode).exitCode;
      } catch (_) {
        await report('failed');
        rethrow;
      }
      notice = t(
          'MSTSC started. Connection unconfirmed. Check VPN, Windows permissions and consent.',
          'MSTSC запущен. Подключение не подтверждено. Проверьте VPN, права Windows и согласие сотрудника.');
      unawaited(report('started').then((_) async {
        final code = await exit;
        await report('exited');
        if (mounted && code != 0) {
          setState(() => notice = t(
              'MSTSC exit $code. Check VPN, server and Windows permissions.',
              'Код MSTSC $code. Проверьте VPN, сервер и права Windows.'));
        }
      }));
    } finally {
      login.dispose();
    }
  }

  Future<void> act(Map r, String op) async {
    if (busy) return;
    setState(() {
      busy = true;
      selected = r['session_target'];
      notice = null;
    });
    try {
      if (op == 'view' || op == 'control') {
        await shadow(r, op);
        return;
      }
      String message = '';
      final ok = await showDialog<bool>(
          context: context,
          builder: (ctx) => AlertDialog(
                  title: Text(
                      "${label(op)} · ${r['username']} #${r['session_id']}"),
                  content: SingleChildScrollView(
                      child: Column(mainAxisSize: MainAxisSize.min, children: [
                    Text(
                        "${r['display_name'] ?? ''} · ${r['transport']} · ${label(r['state'])}\n${formatYesDeskTime(r['logon_at'])}"),
                    if (op == 'session_logoff')
                      Text(t('Unsaved work may be lost.',
                          'Несохранённые данные могут быть потеряны.')),
                    if (op == 'session_notify')
                      TextField(
                          maxLength: 400, onChanged: (v) => message = v.trim())
                  ])),
                  actions: [
                    TextButton(
                        onPressed: () => Navigator.pop(ctx),
                        child: Text(t('Close', 'Закрыть'))),
                    if (op != 'details')
                      FilledButton(
                          onPressed: () => Navigator.pop(ctx, true),
                          child: Text(t('Confirm', 'Подтвердить')))
                  ]));
      if (!mounted ||
          !widget.active ||
          ok != true ||
          op == 'session_notify' && message.isEmpty) return;
      await widget.admin.run(op, '', {
        'target': r['session_target'],
        'session': r['session_id'],
        if (message.isNotEmpty) 'message': message
      });
      notice = t('Windows accepted the operation', 'Windows приняла операцию');
      await load();
    } on OSError catch (e) {
      notice = t('Windows error ${e.errorCode}. Check credentials and access.',
          'Ошибка Windows ${e.errorCode}. Проверьте учётную запись и доступ.');
    } catch (_) {
      notice = t(
          'Check access and refresh the session. The user may have signed out.',
          'Проверьте доступ и обновите сеанс. Возможно, пользователь вышел.');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  String idle(Map r) {
    final at = DateTime.tryParse('${r['last_input_at']}');
    final end = DateTime.tryParse('${data['sessions_at']}');
    return at == null || end == null || end.isBefore(at)
        ? '—'
        : '${end.difference(at).inMinutes} ${t("min", "мин")}';
  }

  @override
  Widget build(BuildContext context) {
    super.build(context);
    final list = rows
        .where((r) =>
            (filter == 'all' || r['state'] == filter) &&
            "${r['username']} ${r['display_name'] ?? ''}"
                .toLowerCase()
                .contains(query))
        .toList();
    list.sort((a, b) =>
        (ascending ? 1 : -1) *
        (sort == 'session_id'
            ? (a[sort] as int).compareTo(b[sort])
            : '${a[sort]}'.compareTo('${b[sort]}')));
    final keys = [
      'username',
      'session_id',
      'state',
      'logon_at',
      'last_input_at'
    ];
    final states = ['active', 'locked', 'disconnected', 'connected', 'other'];
    return Column(children: [
      Wrap(
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 8,
          children: [
            SizedBox(
                width: 180,
                child: TextField(
                    onChanged: (v) =>
                        setState(() => query = v.trim().toLowerCase()),
                    decoration: InputDecoration(
                        isDense: true,
                        hintText: t('Search user', 'Поиск сотрудника')))),
            DropdownButton<String>(
                value: filter,
                items: [
                  for (final s in ['all', ...states])
                    DropdownMenuItem(
                        value: s,
                        child: Text(
                            '${label(s)} (${s == 'all' ? rows.length : rows.where((r) => r['state'] == s).length})'))
                ],
                onChanged: (v) => setState(() => filter = v!)),
            IconButton(
                onPressed: busy || loading ? null : load,
                icon: const Icon(Icons.refresh)),
            Text(formatYesDeskTime(data['sessions_at'], seconds: true)),
            for (final state in states.take(3))
              Text(
                  '${label(state)} · ${rows.where((r) => r["state"] == state && r["fresh"] == true).length}'),
            if (data.isNotEmpty && data['session_snapshot'] != 'complete')
              Text(t('Incomplete snapshot', 'Неполный снимок')),
          ]),
      if (notice != null) Text(notice!),
      if (busy || loading) const LinearProgressIndicator(),
      Expanded(
          child: list.isEmpty
              ? Center(child: Text(t('No sessions', 'Нет сеансов')))
              : Scrollbar(
                  controller: scroll,
                  thumbVisibility: true,
                  child: SingleChildScrollView(
                      controller: scroll,
                      child: SingleChildScrollView(
                          scrollDirection: Axis.horizontal,
                          child: DataTable(
                              showCheckboxColumn: false,
                              columnSpacing: 12,
                              horizontalMargin: 8,
                              dataRowMinHeight: 44,
                              dataRowMaxHeight: 52,
                              sortColumnIndex: keys.indexOf(sort) + 1,
                              sortAscending: ascending,
                              columns: [
                                const DataColumn(label: Text('')),
                                for (final s in [
                                  t('User', 'Пользователь'),
                                  'ID',
                                  t('State', 'Состояние'),
                                  t('Signed in', 'Вход'),
                                  t('Idle', 'Простой')
                                ])
                                  DataColumn(
                                      label: Text(s),
                                      onSort: (i, asc) => setState(() {
                                            sort = keys[i - 1];
                                            ascending = asc;
                                          }))
                              ],
                              rows: [
                                for (final r in list)
                                  DataRow(
                                      selected: selected != null &&
                                          selected == r['session_target'],
                                      onSelectChanged: (_) => setState(
                                          () => selected = r['session_target']),
                                      cells: [
                                        DataCell(PopupMenuButton<String>(
                                            enabled: !busy,
                                            onSelected: (v) => act(r, v),
                                            itemBuilder: (_) => [
                                                  for (final op in [
                                                    'details',
                                                    if (r['fresh'] == true &&
                                                        r['session_target'] !=
                                                            null) ...[
                                                      if (r['state'] ==
                                                          'active') ...[
                                                        if (r['transport'] ==
                                                            'rdp') ...[
                                                          'view',
                                                          'control'
                                                        ],
                                                        'session_notify'
                                                      ],
                                                      if (widget.manager) ...[
                                                        if (r['transport'] ==
                                                                'rdp' &&
                                                            ['active', 'locked']
                                                                .contains(
                                                                    r['state']))
                                                          'session_disconnect',
                                                        'session_logoff'
                                                      ]
                                                    ]
                                                  ])
                                                    PopupMenuItem(
                                                        value: op,
                                                        child: Text(label(op)))
                                                ])),
                                        DataCell(Text(
                                            "${r['display_name'] ?? ''}\n${r['username']}")),
                                        DataCell(Text("${r['session_id']}")),
                                        DataCell(Text(
                                            "${r['transport']} · ${label(r['state'])}${r['fresh'] == true ? '' : ' *'}")),
                                        DataCell(Text(
                                            formatYesDeskTime(r['logon_at']))),
                                        DataCell(Text(idle(r)))
                                      ])
                              ])))))
    ]);
  }
}
