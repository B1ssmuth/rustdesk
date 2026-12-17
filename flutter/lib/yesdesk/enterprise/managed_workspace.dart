import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../theme.dart';
import '../widgets.dart';
import '../ssh/widgets/ssh_strings.dart';
import '../date_time.dart';

import 'corporate_session.dart';
import 'workspace_ui.dart';
import 'corporate_audit_labels.dart';
import 'device_monitoring.dart';
import 'windows_admin.dart';
import 'windows_diagnostics.dart';
import 'windows_power.dart';
import 'windows_events.dart';
import 'windows_processes.dart';
import 'windows_services.dart';

typedef WorkspaceApi = Future<dynamic> Function(String path,
    {Map<String, String>? query, String method, Map<String, dynamic>? body});

class _DirectoryFolder {
  _DirectoryFolder(this.label);

  final String label;
  final children = <String, _DirectoryFolder>{};
  final computers = <Map<String, dynamic>>[];
}

class ManagedWorkspace extends StatefulWidget {
  const ManagedWorkspace(
      {super.key,
      required this.language,
      required this.query,
      required this.tiles,
      required this.favorites,
      this.visible = true,
      required this.onConnect,
      this.onUnattended,
      this.api,
      this.session});

  final String language;
  final String query;
  final bool tiles;
  final bool favorites;
  final bool visible;
  final WorkspaceApi? api;
  final CorporateSession? session;
  final Future<void> Function(String id) onConnect;
  final Future<void> Function(
          String id, String device, String key, String windowsSession)?
      onUnattended;

  @override
  State<ManagedWorkspace> createState() => _ManagedWorkspaceState();
}

class _ManagedWorkspaceState extends State<ManagedWorkspace> {
  static final _yesDeskId = RegExp(r'^[A-Za-z0-9_-]{4,32}$');

  Timer? _search;
  late final Timer _refresh;
  late final Timer _durationTick;
  static const _pageSize = 100;
  final _catalogScroll = ScrollController();
  final _collapsedFolders = <String>{};
  final _rows = <String, Map<String, dynamic>>{};
  List<Map<String, dynamic>> _visibleRows = [];
  List<({int depth, String? folder, String label, Map<String, dynamic>? row})>
      _directory = [];
  Map<String, dynamic>? _catalog;
  Object? _catalogError;
  int _nextOffset = 0;
  int _catalogGeneration = 0;
  bool _hasNext = false;
  bool _catalogLoading = false;
  String? _hotel;
  String _statusFilter = 'all';
  String _sort = 'hostname';
  final _columns = {'user', 'status', 'id'};
  Map<String, dynamic>? _selected;
  Future<dynamic>? _history;
  String _historyUser = '';
  String? _historyTransport;
  DateTimeRange? _historyDates;
  Map<String, dynamic>? _cardTab;
  bool _showCardTab = false;
  bool _expanded = false;
  static const _widthKey = 'yesdesk-card-width';
  double? _width = double.tryParse(WorkspaceUi.read(_widthKey));

  Future<void> _reconnect(RecentComputer item) async {
    if (!mounted ||
        _launching ||
        !_session.hasAdMfa ||
        !_session.canReadDirectory ||
        widget.onUnattended == null) return;
    await _launchUnattended(item.id, item.device);
    if (mounted && _notice != null && !widget.visible) {
      ScaffoldMessenger.maybeOf(context)
          ?.showSnackBar(SnackBar(content: Text(_notice!)));
    }
  }

  String? _notice;
  bool _treeVisible = true;
  bool _launching = false;
  bool _legacyWorkspace = false;
  CorporateSession get _session => widget.session ?? corporateSession;
  WorkspaceApi get request => widget.api ?? _session.api;
  String t(String en, String ru) => SshStrings(widget.language).text(en, ru);

  @override
  void initState() {
    super.initState();
    if (widget.session == null) recentComputers.reconnect = _reconnect;
    _catalogScroll.addListener(_loadNearEnd);
    if (widget.visible) _load(reset: true);
    _refresh = Timer.periodic(const Duration(seconds: 30), (_) {
      if (!widget.visible) return;
      _load();
      if (_selected != null || _showCardTab) setState(_loadHistory);
    });
    _durationTick = Timer.periodic(const Duration(seconds: 1), (_) {
      if (widget.visible && (_selected != null || _showCardTab))
        setState(() {});
    });
  }

  @override
  void didUpdateWidget(ManagedWorkspace old) {
    super.didUpdateWidget(old);
    if (old.query != widget.query || old.favorites != widget.favorites) {
      _search?.cancel();
      _search = Timer(const Duration(milliseconds: 250), () {
        if (mounted) _load(reset: true);
      });
    } else if (widget.visible && !old.visible) {
      _load();
    }
  }

  @override
  void dispose() {
    _search?.cancel();
    if (recentComputers.reconnect == _reconnect) {
      recentComputers.reconnect = null;
    }
    _refresh.cancel();
    _durationTick.cancel();
    _catalogScroll.dispose();
    super.dispose();
  }

  String _rowKey(Map<String, dynamic> row) {
    if (row['ad_id'] case final Object id) return 'ad:$id';
    if (row['device_id'] case final Object id) return 'device:$id';
    return 'host:${row['dns_name'] ?? row['hostname']}';
  }

  void _loadNearEnd() {
    if (widget.visible &&
        _catalogScroll.hasClients &&
        _catalogScroll.position.hasContentDimensions &&
        _catalogScroll.position.extentAfter < 320 &&
        _hasNext &&
        _catalogError == null) {
      _load(append: true);
    }
  }

  Future<void> _load({bool reset = false, bool append = false}) async {
    if (_catalogLoading && !reset) return;
    if (reset) {
      _hasNext = false;
      if (_catalogScroll.hasClients) _catalogScroll.jumpTo(0);
      _catalog = null;
      _rows.clear();
      _visibleRows = [];
      _directory = [];
      _nextOffset = 0;
    }
    final generation = ++_catalogGeneration;
    final limit = append ? _nextOffset + _pageSize : _nextOffset;
    final query = {
      'q': widget.query.trim(),
      if (_hotel case final String hotel) 'hotel': hotel,
      'status': _statusFilter,
      'favorites': '${widget.favorites}',
      'sort': _sort,
    };
    setState(() {
      _catalogError = null;
      _catalogLoading = true;
    });
    try {
      final rows = <String, Map<String, dynamic>>{};
      var offset = append ? _nextOffset : 0;
      late Map<String, dynamic> page;
      Map<String, dynamic>? catalog;
      do {
        page = await _loadCatalog({...query, 'offset': '$offset'})
            as Map<String, dynamic>;
        if (!mounted || generation != _catalogGeneration) return;
        catalog ??= page;
        for (final row in (page['rows'] as List).cast<Map<String, dynamic>>()) {
          rows[_rowKey(row)] = row;
        }
        offset += _pageSize;
      } while (offset < limit && page['has_next'] == true);
      setState(() {
        _catalog = append ? _catalog : catalog;
        if (!append) _rows.clear();
        // Keep the freshest copy when a row moves between offset pages.
        _rows.addAll(rows);
        if (widget.session == null) recentComputers.refresh(_rows);
        _visibleRows = _rows.values.toList(growable: false);
        _nextOffset = offset;
        _hasNext = page['has_next'] == true;
        _catalogLoading = false;
        _directory = _directoryEntries();
        if (_selected case final selected?) {
          _selected = _rows[_rowKey(selected)] ?? selected;
        }
      });
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _loadNearEnd();
      });
    } catch (error) {
      if (!mounted || generation != _catalogGeneration) return;
      setState(() {
        _catalogLoading = false;
        _catalogError = error;
      });
    }
  }

  Future<dynamic> _loadCatalog(Map<String, String> query) async {
    if (!_legacyWorkspace) {
      try {
        return await request('/v2/workspace/ad-tree', query: query);
      } on CorporateApiError catch (error) {
        if (error.statusCode != 404) rethrow;
        _legacyWorkspace = true;
      }
    }
    return request('/v2/workspace', query: query);
  }

  String _value(Object? value) => value?.toString() ?? '—';

  bool _agentFresh(Map<String, dynamic> row) =>
      row['agent_registered'] == true && row['online'] == true;

  String _status(Map<String, dynamic> row) {
    if (row['agent_registered'] != true) {
      return t('No inventory agent', 'Агент не зарегистрирован');
    }
    return _agentFresh(row)
        ? t('Agent reporting', 'Агент на связи')
        : t('Offline', 'Не в сети');
  }

  String _inventoryStatus(Map<String, dynamic> row) {
    final state = switch (row['inventory_status']) {
      'fresh' => t('Current', 'Актуальна'),
      'stale' => t('Stale', 'Устарела'),
      _ => t('No inventory yet', 'Нет данных'),
    };
    final time = formatYesDeskTime(row['inventory_received_at'], seconds: true);
    return row['inventory_received_at'] == null ? state : '$state · $time';
  }

  String _corporateStatus(Map<String, dynamic> row) =>
      switch (row['corporate_status']) {
        'station_ready' =>
          t('Station authorization current', 'Допуск станции актуален'),
        'expired' =>
          t('Transport authorization expired', 'Допуск транспорта истёк'),
        'awaiting_kerberos' => t('Waiting for machine Kerberos authorization',
            'Ожидается допуск Kerberos компьютера'),
        _ => t('Transport authorization unavailable',
            'Допуск транспорта недоступен'),
      };

  String _activeEmployee(Map<String, dynamic> row) {
    final name = row['windows_user'] as String?;
    final last = name == null
        ? null
        : '${t('Last user', 'Последний пользователь')}: $name';
    final unknown = t('Status unknown', 'Состояние неизвестно');
    return switch (row['windows_user_state']) {
      'active' when name != null => '$name — ${t('Active', 'Активен')}',
      'locked' when name != null => '$name — ${t('Locked', 'Заблокирован')}',
      'rdp' when name != null => '$name — RDP',
      'last' => last ?? unknown,
      'offline' when last != null => '${t('Offline', 'Не в сети')}. $last',
      'offline' => '${t('Offline', 'Не в сети')}. $unknown',
      null when _agentFresh(row) && name != null => name,
      _ when last != null => '$unknown. $last',
      _ => unknown,
    };
  }

  void _loadHistory() {
    final id = (_showCardTab ? _cardTab : _selected)?['device_id'];
    final dates = _historyDates;
    _history = id == null
        ? null
        : request('/v2/devices/$id/history', query: {
            if (_historyUser.isNotEmpty) 'username': _historyUser,
            if (_historyTransport case final transport?) 'transport': transport,
            if (dates != null) ...{
              'since': dates.start.toUtc().toIso8601String(),
              'until':
                  DateTime(dates.end.year, dates.end.month, dates.end.day + 1)
                      .toUtc()
                      .toIso8601String(),
            },
          });
  }

  void _select(Map<String, dynamic> row) => setState(() {
        _selected = row;
        _loadHistory();
        _notice = null;
      });

  Future<void> _preferences(Map<String, dynamic> row,
      {bool? favorite, String? group}) async {
    final id = row['device_id'];
    if (id == null || row['agent_registered'] != true) return;
    try {
      await request('/v2/devices/$id/preferences', method: 'PUT', body: {
        'favorite': favorite ?? row['favorite'],
        'group_name': group ?? row['group_name'],
      });
      if (mounted)
        setState(() {
          row['favorite'] = favorite ?? row['favorite'];
          row['group_name'] = group ?? row['group_name'];
        });
      if (mounted) _load();
    } catch (_) {
      if (mounted)
        setState(() => _notice = t('Could not update device preferences.',
            'Не удалось сохранить настройки устройства.'));
    }
  }

  bool _matchesSelection(Map<String, dynamic> row) =>
      _selected != null && _rowKey(_selected!) == _rowKey(row);

  Widget _record(Map<String, dynamic> row) {
    return ListTile(
      selected: _matchesSelection(row),
      title: Text(_value(row['hostname']),
          maxLines: 1, overflow: TextOverflow.ellipsis),
      subtitle: Text(
          [
            if (_columns.contains('user')) _activeEmployee(row),
            if (_columns.contains('status') &&
                (!_columns.contains('user') ||
                    row['windows_user_state'] != 'offline'))
              _status(row),
            if (_columns.contains('id')) _value(row['yesdesk_id']),
          ].join(' · '),
          maxLines: widget.tiles ? 2 : 1,
          overflow: TextOverflow.ellipsis),
      trailing: row['agent_registered'] == true
          ? IconButton(
              tooltip: t('Favorite', 'Избранное'),
              icon: Icon(
                  row['favorite'] == true ? Icons.star : Icons.star_outline),
              onPressed: () =>
                  _preferences(row, favorite: row['favorite'] != true))
          : null,
      onTap: () => _select(row),
    );
  }

  void _switchCardTab(bool show) => setState(() {
        _showCardTab = show;
        _notice = null;
        _loadHistory();
      });

  Widget _cardTabs() => Row(children: [
        TextButton(
          onPressed: _showCardTab ? () => _switchCardTab(false) : null,
          child: Text(t('Directory', 'Каталог')),
        ),
        TextButton(
          onPressed: _showCardTab ? null : () => _switchCardTab(true),
          child: Text(_value(_cardTab?['hostname'])),
        ),
        IconButton(
          tooltip: t('Close computer tab', 'Закрыть вкладку компьютера'),
          icon: const Icon(Icons.close),
          onPressed: () {
            _cardTab = null;
            _switchCardTab(false);
          },
        ),
      ]);

  Widget _details(Map<String, dynamic> row) => LayoutBuilder(
        builder: (context, box) => SingleChildScrollView(
          primary: false,
          child: SizedBox(
              height: box.maxHeight.clamp(500.0, double.infinity),
              child: _cardContent(row)),
        ),
      );

  Widget _cardContent(Map<String, dynamic> row) {
    final hardware = row['metadata'] as Map<String, dynamic>? ?? {};
    final lastSeen = formatYesDeskTime(row['last_heartbeat'], seconds: true);
    final id = row['yesdesk_id'] as String?;
    final deviceId = row['device_id'];
    final adId = row['ad_id'];
    final windows = adId is String
        ? WindowsAdmin(adId, request,
            deviceId: deviceId as String?, native: true)
        : null;
    final audit = _session.canReadAudit;
    final windowsIndex = audit ? 5 : 4;
    final security = _session.hasPermission('windows_security');
    return DefaultTabController(
        key: ValueKey((_rowKey(row), audit, windows != null)),
        length: windowsIndex + (windows == null ? 0 : 5),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            ListTile(
              dense: true,
              title: Text(_value(row['hostname']),
                  maxLines: 1, overflow: TextOverflow.ellipsis),
              subtitle: Text(_status(row),
                  maxLines: 1, overflow: TextOverflow.ellipsis),
              trailing: _showCardTab
                  ? null
                  : Row(mainAxisSize: MainAxisSize.min, children: [
                      IconButton(
                        icon: Icon(_expanded
                            ? Icons.fullscreen_exit
                            : Icons.fullscreen),
                        tooltip: _expanded
                            ? t('Restore card', 'Свернуть карточку')
                            : t('Expand card', 'Развернуть карточку'),
                        onPressed: () => setState(() => _expanded = !_expanded),
                      ),
                      IconButton(
                        icon: const Icon(Icons.open_in_new),
                        tooltip: t(
                            'Open computer tab', 'Открыть вкладку компьютера'),
                        onPressed: () {
                          _cardTab = row;
                          _switchCardTab(true);
                        },
                      ),
                      IconButton(
                        icon: const Icon(Icons.close),
                        tooltip: t('Close', 'Закрыть'),
                        onPressed: () => setState(() {
                          _selected = null;
                          _expanded = false;
                        }),
                      ),
                    ]),
            ),
            TabBar(isScrollable: true, tabs: [
              Tab(text: t('Overview', 'Обзор')),
              Tab(text: t('Usage history', 'История использования')),
              Tab(text: t('Monitoring', 'Мониторинг')),
              Tab(text: t('Programs', 'Программы')),
              if (audit) Tab(text: t('Action log', 'Журнал действий')),
              if (windows != null)
                Tab(text: t('Windows events', 'Журналы Windows')),
              if (windows != null) Tab(text: t('Processes', 'Процессы')),
              if (windows != null) Tab(text: t('Services', 'Службы')),
              if (windows != null) Tab(text: t('Diagnostics', 'Диагностика')),
              if (windows != null) Tab(text: t('Sessions', 'Сеансы')),
            ]),
            Expanded(
                child: TabBarView(children: [
              ListView(padding: const EdgeInsets.all(12), children: [
                _detail(t('Hotel', 'Отель'),
                    _hotelName(row['hotel'] as String? ?? '')),
                _detail(t('Windows user', 'Пользователь Windows'),
                    _activeEmployee(row)),
                YesDeskCredential(
                  label: 'YES Desk ID',
                  value: _value(id),
                  copyLabel: t('Copy ID', 'Скопировать ID'),
                  onCopy: id == null || id.isEmpty
                      ? null
                      : () => Clipboard.setData(ClipboardData(text: id)),
                ),
                _detail(t('IP address', 'IP-адрес'),
                    (hardware['addresses'] as List?)?.join(', ') ?? '—'),
                _detail(t('Operating system', 'Операционная система'),
                    _value(hardware['os'])),
                _detail(t('Active sessions', 'Активные сеансы'),
                    _value(row['active_session_count'])),
                _detail(t('Agent version', 'Версия агента'),
                    _value(hardware['agent_version'])),
                _detail(t('Agent build', 'Сборка агента'),
                    _value(row['agent_build'])),
                _detail(
                    t('Client version', 'Версия клиента'),
                    _value(
                        row['client_version'] ?? hardware['client_version'])),
                _detail(t('Client build', 'Сборка клиента'),
                    _value(hardware['client_build'])),
                _detail('CPU', _value(hardware['cpu'])),
                _detail('RAM', _size(hardware['ram_bytes'])),
                _detail(
                    t('Disks', 'Диски'),
                    [
                      if (hardware['disks'] case final List disks)
                        for (final disk in disks.whereType<Map>())
                          '${_value(disk['name'])} · ${_size(disk['bytes'])}',
                    ].join('\n')),
                _detail(
                    t('Agent last seen', 'Последняя связь агента'), lastSeen),
                if (row.containsKey('inventory_status'))
                  _detail(
                      t('Inventory', 'Инвентаризация'), _inventoryStatus(row)),
                if (row.containsKey('corporate_status'))
                  _detail(
                      t('Corporate connection', 'Корпоративное подключение'),
                      _corporateStatus(row)),
                if (windows != null && windows.native)
                  WindowsPower(
                      key: ValueKey((_rowKey(row), 'agent-power')),
                      admin: windows,
                      text: t),
                if (row['agent_registered'] == true)
                  TextFormField(
                      key: ValueKey((_rowKey(row), 'device-group')),
                      initialValue: row['group_name'] as String,
                      maxLength: 80,
                      onFieldSubmitted: (value) =>
                          _preferences(row, group: value),
                      decoration: InputDecoration(
                          labelText: t('Group (Enter to save)',
                              'Группа (Enter для сохранения)'))),
              ]),
              Column(children: [
                if (deviceId != null) _historyFilters(),
                Expanded(
                    child: FutureBuilder<dynamic>(
                        future: _history,
                        builder: (context, snapshot) {
                          if (_history == null)
                            return Center(
                                child: Text(t('No agent sessions.',
                                    'Сеансов агента нет.')));
                          if (snapshot.hasError)
                            return Center(
                                child: Text(t('Session history unavailable.',
                                    'История сеансов недоступна.')));
                          if (!snapshot.hasData)
                            return const Center(
                                child: CircularProgressIndicator());
                          if ((snapshot.data as List).isEmpty)
                            return Center(
                                child: Text(t('No session history.',
                                    'История сеансов пуста.')));
                          return ListView(children: [
                            for (final entry in snapshot.data as List)
                              _sessionEntry(entry as Map<String, dynamic>),
                          ]);
                        })),
              ]),
              _deviceInventory(deviceId, programs: false),
              Column(children: [
                Expanded(
                  child: _deviceInventory(deviceId,
                      programs: true,
                      softwareAdmin:
                          _session.canManageSoftware || _session.canReadAudit
                              ? windows
                              : null,
                      canRemoveSoftware: _session.canManageSoftware),
                ),
              ]),
              if (audit && deviceId != null)
                _DeviceAudit(
                    key: ValueKey(deviceId),
                    text: t,
                    load: (query) =>
                        request('/v2/devices/$deviceId/audit', query: query))
              else if (audit)
                Center(
                    child: Text(t('No device audit', 'Нет аудита устройства'))),
              if (windows != null) ...[
                WindowsReadTab(
                  key: ValueKey((_rowKey(row), 'events')),
                  index: windowsIndex,
                  visible: widget.visible,
                  builder: (active) => WindowsEvents(
                      admin: windows,
                      text: t,
                      canReadSecurity: security,
                      active: active),
                ),
                WindowsReadTab(
                  key: ValueKey((_rowKey(row), 'processes')),
                  index: windowsIndex + 1,
                  visible: widget.visible,
                  builder: (active) =>
                      WindowsProcesses(admin: windows, text: t, active: active),
                ),
                WindowsReadTab(
                  key: ValueKey((_rowKey(row), 'services')),
                  index: windowsIndex + 2,
                  visible: widget.visible,
                  builder: (active) =>
                      WindowsServices(admin: windows, text: t, active: active),
                ),
                WindowsReadTab(
                  key: ValueKey((_rowKey(row), 'diagnostics')),
                  index: windowsIndex + 3,
                  visible: widget.visible,
                  builder: (active) => WindowsDiagnostics(
                      admin: windows, text: t, active: active),
                ),
                WindowsReadTab(
                  key: ValueKey((_rowKey(row), 'sessions')),
                  index: windowsIndex + 4,
                  visible: widget.visible,
                  builder: (active) => WindowsDiagnostics(
                    admin: windows,
                    text: t,
                    active: active,
                    sessionsOnly: true,
                  ),
                ),
              ],
            ])),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
              child: ConstrainedBox(
                  constraints: const BoxConstraints(maxHeight: 88),
                  child: SingleChildScrollView(child: _connectionActions(row))),
            ),
          ],
        ));
  }

  void _openMaintenance(Map<String, dynamic> row) {
    final deviceId = row['device_id'];
    final adId = row['ad_id'];
    if (!_session.canManageSoftware ||
        row['workstation_policy_eligible'] != true ||
        deviceId is! String ||
        adId is! String) return;
    final admin = WindowsAdmin(adId, request, deviceId: deviceId, native: true);
    showDialog<void>(
      context: context,
      builder: (context) => Dialog(
        child: SizedBox(
          width: 1100,
          height: 720,
          child: Column(children: [
            ListTile(
              title: Text(
                  t('Workstation maintenance', 'Обслуживание рабочих станций')),
              subtitle: Text(_value(row['hostname'])),
              trailing: IconButton(
                icon: const Icon(Icons.close),
                tooltip: t('Close', 'Закрыть'),
                onPressed: () => Navigator.pop(context),
              ),
            ),
            Expanded(
              child: _deviceInventory(deviceId,
                  programs: true,
                  softwareAdmin: admin,
                  canRemoveSoftware: true,
                  administrationOnly: true),
            ),
          ]),
        ),
      ),
    );
  }

  Widget _deviceInventory(
    Object? deviceId, {
    required bool programs,
    WindowsAdmin? softwareAdmin,
    bool canRemoveSoftware = false,
    bool administrationOnly = false,
  }) {
    if (deviceId == null) {
      return Center(
          child: Text(t('No inventory agent', 'Агент не зарегистрирован')));
    }
    return DeviceMonitoring(
      key:
          ValueKey((deviceId, programs, administrationOnly, canRemoveSoftware)),
      text: t,
      programs: programs,
      softwareAdmin: softwareAdmin,
      canRemoveSoftware: canRemoveSoftware,
      administrationOnly: administrationOnly,
      refreshPrograms: programs && canRemoveSoftware
          ? () async => request('/v2/software/agent/devices/$deviceId/refresh',
              method: 'POST')
          : null,
      load: () => request('/v2/devices/$deviceId/monitoring',
          query: {if (programs) 'programs': 'true'}),
    );
  }

  Widget _historyFilters() => Wrap(
        spacing: 8,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          SizedBox(
            width: 200,
            child: TextFormField(
              maxLength: 256,
              initialValue: _historyUser,
              decoration: InputDecoration(
                counterText: '',
                labelText: t('User (Enter)', 'Пользователь (Enter)'),
              ),
              onFieldSubmitted: (value) => setState(() {
                _historyUser = value.trim();
                _loadHistory();
              }),
            ),
          ),
          DropdownButton<String>(
            value: _historyTransport ?? 'all',
            items: [
              for (final entry in {
                'all': t('All session types', 'Все типы сеансов'),
                'console': t('Local session', 'Локальный сеанс'),
                'rdp': 'RDP',
                'unknown': t('Unknown', 'Неизвестный тип'),
              }.entries)
                DropdownMenuItem(value: entry.key, child: Text(entry.value)),
            ],
            onChanged: (value) => setState(() {
              _historyTransport = value == 'all' ? null : value;
              _loadHistory();
            }),
          ),
          TextButton(
            onPressed: () async {
              final today = DateTime.now();
              final dates = await showDateRangePicker(
                context: context,
                firstDate: DateTime(2000),
                lastDate: today,
                initialDateRange: _historyDates,
              );
              if (!mounted || dates == null) return;
              setState(() {
                _historyDates = dates;
                _loadHistory();
              });
            },
            child: Text(_historyDates == null
                ? t('Period', 'Период')
                : '${MaterialLocalizations.of(context).formatCompactDate(_historyDates!.start)}'
                    ' – ${MaterialLocalizations.of(context).formatCompactDate(_historyDates!.end)}'),
          ),
          if (_historyDates != null)
            IconButton(
              tooltip: t('Clear period', 'Сбросить период'),
              icon: const Icon(Icons.clear),
              onPressed: () => setState(() {
                _historyDates = null;
                _loadHistory();
              }),
            ),
        ],
      );

  Widget _sessionEntry(Map<String, dynamic> entry) {
    final start = yesDeskLocalTime(entry['started_at']);
    final end = yesDeskLocalTime(entry['ended_at']);
    final measuredUntil =
        end ?? (entry['current'] == true ? DateTime.now() : null);
    final duration = start == null || measuredUntil == null
        ? '—'
        : formatYesDeskDuration(measuredUntil.difference(start),
            russian: widget.language.toLowerCase().startsWith('ru'));
    final login = _value(entry['username']);
    final name = entry['display_name'] as String? ?? login;
    final transport = switch (entry['transport']) {
      'console' => t('Local session', 'Локальный сеанс'),
      'rdp' => 'RDP',
      _ => t('Unknown session type', 'Тип сеанса неизвестен'),
    };
    final status = switch (entry['kind']) {
      'active' => t('Active', 'Активен'),
      'locked' => t('Locked', 'Заблокирован'),
      'lock' => t('Lock', 'Блокировка'),
      'unlock' => t('Unlock', 'Разблокировка'),
      'local_logon' => t('Local logon', 'Локальный вход'),
      'rdp_connect' => t('RDP connection', 'RDP-подключение'),
      'rdp_disconnect' => t('RDP disconnection', 'RDP-отключение'),
      'connected' => t('Connected', 'Подключён'),
      'disconnected' => t('Disconnected', 'Отключён'),
      'ended' => t('Ended', 'Завершён'),
      'logoff' => t('Signed out', 'Выход из системы'),
      'logon' => t('Signed in', 'Вход в систему'),
      _ => t('Status unknown', 'Состояние неизвестно'),
    };
    return ListTile(
      title: Text(name),
      subtitle: Text([
        if (login != name) login,
        '$transport · $status',
        if (start != null)
          '${t('Start', 'Начало')}: ${formatYesDeskTime(start)}',
        if (start != null)
          '${t('End', 'Завершение')}: ${formatYesDeskTime(end)}',
        if (start != null) '${t('Duration', 'Длительность')}: $duration',
        if (start == null)
          '${t('Recorded', 'Событие')}: ${formatYesDeskTime(entry['observed_at'])}',
      ].join('\n')),
    );
  }

  Widget _detail(String label, String value) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 5),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(label, style: Theme.of(context).textTheme.labelMedium),
            SelectableText(value.isEmpty ? '—' : value),
          ],
        ),
      );

  String _size(Object? bytes) =>
      bytes is num ? '${(bytes / (1 << 30)).toStringAsFixed(1)} GiB' : '—';

  Future<void> _launch(String id) async {
    setState(() => _launching = true);
    try {
      await widget.onConnect(id);
    } catch (_) {
      if (mounted) {
        setState(() => _notice = t('Could not start the connection.',
            'Не удалось начать подключение.'));
      }
    } finally {
      if (mounted) setState(() => _launching = false);
    }
  }

  Future<String?> _chooseWindowsSession(Object? inventory) async {
    // Older Management versions support the original Console-only handshake.
    if (inventory == null) return '';
    final choices = <String, (String, String, String)>{};
    for (final entry in (inventory as List).whereType<Map>()) {
      if (entry
          case {
            'session_id': final int id,
            'logon_us': final int logon,
            'username': final String username,
            'transport': final String transport,
            'state': final String state,
          }
          when id > 0 &&
              (transport == 'console' || transport == 'rdp') &&
              (state == 'active' || state == 'locked')) {
        choices['$id:$logon:${transport == 'rdp' ? 1 : 0}'] =
            (transport, username, state);
      }
    }
    if (!choices.values.any((choice) => choice.$1 == 'console')) {
      choices['console'] = ('console', '', 'sign_in');
    }
    if (choices.length == 1) return choices.keys.single;
    return showDialog<String>(
      context: context,
      builder: (context) => SimpleDialog(
        title: Text(t('Select a Windows session', 'Выберите сеанс Windows')),
        children: [
          for (final choice in choices.entries)
            SimpleDialogOption(
              onPressed: () => Navigator.pop(context, choice.key),
              child: ListTile(
                leading: Icon(choice.value.$1 == 'rdp'
                    ? Icons.desktop_windows_outlined
                    : Icons.computer_outlined),
                title: Text('${choice.value.$1 == 'rdp' ? 'RDP' : 'Console'}'
                    '${choice.value.$2.isEmpty ? '' : ' · ${choice.value.$2}'}'),
                subtitle: Text(switch (choice.value.$3) {
                  'locked' => t('Locked', 'Заблокирован'),
                  'sign_in' => t('Sign-in screen', 'Экран входа'),
                  _ => t('Active', 'Активен'),
                }),
              ),
            ),
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(t('Cancel', 'Отмена')),
          ),
        ],
      ),
    );
  }

  Future<void> _launchUnattended(String id, String device) async {
    setState(() {
      _launching = true;
      _notice = null;
    });
    try {
      final result = await request('/v2/devices/$device/connection',
          method: 'POST', query: {'mode': 'unattended'});
      if (!mounted) return;
      if (result
          case {
            'device_id': final String target,
            'yesdesk_id': final String deskId,
            'endpoint_key': final String key,
          } when target == device && deskId == id) {
        final session = await _chooseWindowsSession(result['windows_sessions']);
        if (mounted && session != null) {
          final owner = _session.profile?['username'];
          await widget.onUnattended!(id, device, key, session);
          if (mounted &&
              widget.session == null &&
              _session.canReadDirectory &&
              owner == _session.profile?['username']) {
            final row =
                _rows.values.where((r) => r['device_id'] == device).firstOrNull;
            final previous = recentComputers.value
                .where((r) => r.device == device)
                .firstOrNull;
            recentComputers.remember((
              device: device,
              id: id,
              name: row?['hostname'] as String? ?? previous?.name ?? id,
              online: row?['agent_registered'] == true
                  ? (row?['online'] as bool?)
                  : null
            ));
          }
        }
      } else {
        throw StateError('Corporate device identity changed');
      }
    } catch (error) {
      if (mounted) {
        final status = error is CorporateApiError ? error.statusCode : null;
        setState(() => _notice = switch (status) {
              401 =>
                t('Sign in to YES Desk again.', 'Войдите в YES Desk заново.'),
              403 => t('Unattended access to this computer was denied.',
                  'Доступ без подтверждения к этому компьютеру запрещён.'),
              404 => t('The computer is no longer available.',
                  'Компьютер больше недоступен.'),
              503 => t('Could not verify access in AD.',
                  'Не удалось проверить доступ в AD.'),
              _ => t('Could not start unattended access.',
                  'Не удалось начать подключение без подтверждения.'),
            });
      }
    } finally {
      if (mounted) setState(() => _launching = false);
    }
  }

  Widget _connectionActions(Map<String, dynamic> row) {
    final id = row['yesdesk_id'] as String?;
    final validId = id != null && _yesDeskId.hasMatch(id);
    final device = row['device_id'] as String?;
    final unattended =
        device != null && widget.onUnattended != null && _session.hasAdMfa;
    final warning = !_agentFresh(row)
        ? t('Transport availability is unknown without a current agent report.',
            'Актуальных данных агента нет. Доступность транспорта неизвестна.')
        : null;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        FilledButton(
          onPressed: !validId || _launching
              ? null
              : unattended
                  ? () => _launchUnattended(id, device)
                  : () => _launch(id),
          child: Text(t('Connect', 'Подключиться')),
        ),
        if (validId && unattended)
          TextButton(
            onPressed: _launching ? null : () => _launch(id),
            child: Text(t('Connect by ID', 'Подключиться по ID')),
          ),
        if (!validId)
          Text(t('A valid YES Desk ID is required.',
              'Требуется корректный YES Desk ID.')),
        if (row['active_rdp'] == true)
          Text(t('An RDP session is active.', 'Активен RDP-сеанс.'),
              style: TextStyle(color: YesDeskColors.of(context).warning)),
        if (warning != null)
          Text(warning,
              style: TextStyle(color: YesDeskColors.of(context).warning)),
      ],
    );
  }

  String _hotelName(String value) =>
      value.isEmpty ? t('No hotel', 'Без отеля') : value;

  Widget _tree(List hotels) => ListView(children: [
        ListTile(
            title: Text(t('All hotels', 'Все отели')),
            selected: _hotel == null,
            onTap: () => _choose(null)),
        for (final hotel in {...hotels.whereType<String>(), ''})
          ListTile(
            title: Text(_hotelName(hotel)),
            selected: _hotel == hotel,
            onTap: () => _choose(hotel),
          ),
      ]);

  void _choose(String? hotel) {
    _hotel = hotel;
    _selected = null;
    _load(reset: true);
  }

  Iterable<(String, String)> _folderPath(Map<String, dynamic> row) sync* {
    if (row['ad_tree'] case final List nodes when nodes.isNotEmpty) {
      final seen = <String>{};
      for (final node in nodes.whereType<Map>()) {
        if (node case {'id': final String id, 'label': final String label}) {
          if (seen.add(id)) yield (id, label);
        }
      }
      return;
    }

    // Older snapshots contain display paths. Use their full prefixes so
    // identically named departments under different parents stay separate.
    final hotel = row['hotel'] as String? ?? '';
    yield ('legacy-hotel:$hotel', hotel);
    final units = (row['ou_path'] as List? ?? []).whereType<String>().toList();
    final hotelIndex =
        units.indexWhere((unit) => unit.toLowerCase() == hotel.toLowerCase());
    for (var i = hotelIndex + 1; i < units.length; i++) {
      final prefix = units.take(i + 1).map((unit) => unit.toLowerCase());
      yield ('legacy-ou:${jsonEncode(prefix.toList())}', units[i]);
    }
  }

  List<({int depth, String? folder, String label, Map<String, dynamic>? row})>
      _directoryEntries() {
    final root = _DirectoryFolder('');
    for (final row in _rows.values) {
      var parent = root;
      for (final (id, label) in _folderPath(row)) {
        parent = parent.children.putIfAbsent(id, () => _DirectoryFolder(label));
      }
      parent.computers.add(row);
    }

    return _flattenDirectory(root, []).toList();
  }

  Iterable<
          ({
            int depth,
            String? folder,
            String label,
            Map<String, dynamic>? row
          })>
      _flattenDirectory(_DirectoryFolder folder, List<String> ancestry) sync* {
    for (final child in folder.children.entries) {
      final path = [...ancestry, child.key];
      final key = jsonEncode(path);
      yield (
        depth: ancestry.length,
        folder: key,
        label: ancestry.isEmpty
            ? _hotelName(child.value.label)
            : child.value.label,
        row: null,
      );
      if (!_collapsedFolders.contains(key)) {
        yield* _flattenDirectory(child.value, path);
      }
    }
    for (final row in folder.computers) {
      yield (depth: ancestry.length, folder: null, label: '', row: row);
    }
  }

  Widget _directoryRow(int index) {
    final entry = _directory[index];
    final folder = entry.folder;
    final expanded = !_collapsedFolders.contains(folder);
    return Padding(
      padding: EdgeInsetsDirectional.only(start: 16.0 * entry.depth),
      child: folder == null
          ? _record(entry.row!)
          : ListTile(
              key: ValueKey(folder),
              leading: Icon(expanded ? Icons.expand_more : Icons.chevron_right),
              title: Text(entry.label),
              onTap: () {
                setState(() {
                  if (!_collapsedFolders.add(folder)) {
                    _collapsedFolders.remove(folder);
                  }
                  _directory = _directoryEntries();
                });
                WidgetsBinding.instance.addPostFrameCallback((_) {
                  if (mounted) _loadNearEnd();
                });
              },
            ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final tab = _cardTab;
    if (_showCardTab && tab != null) {
      final row = _rows[_rowKey(tab)] ?? tab;
      return Column(children: [
        _cardTabs(),
        if (_notice != null) Text(_notice!),
        Expanded(child: _details(row)),
      ]);
    }
    final data = _catalog;
    final error = _catalogError;
    if (data == null) {
      if (error == null) {
        return const Center(child: CircularProgressIndicator());
      }
      return Center(
          child: TextButton(
              onPressed: _load,
              child: Text(error is CorporateApiError &&
                      [401, 403].contains(error.statusCode)
                  ? t('Directory access denied.', 'Доступ к каталогу запрещён.')
                  : t('Directory unavailable. Retry',
                      'Каталог недоступен. Повторить'))));
    }
    final selected = _selected;
    final current = selected == null ? null : _rows[_rowKey(selected)];
    final maintenanceTarget = current != null &&
            current['workstation_policy_eligible'] == true &&
            current['device_id'] is String &&
            current['ad_id'] is String
        ? current
        : null;
    final rows = _visibleRows;
    final sync = data['sync'] as Map<String, dynamic>?;
    final hotels = data['hotels'] as List? ?? [];
    return Column(children: [
      if (_cardTab != null) _cardTabs(),
      Offstage(
          offstage: _expanded && current != null,
          child: SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(children: [
                IconButton(
                    icon: const Icon(Icons.account_tree_outlined),
                    tooltip: t('Hotels', 'Отели'),
                    onPressed: () =>
                        setState(() => _treeVisible = !_treeVisible)),
                IconButton(
                    icon: const Icon(Icons.refresh),
                    tooltip: t('Refresh', 'Обновить'),
                    onPressed: _load),
                if (_session.canManageSoftware)
                  TextButton.icon(
                    onPressed: maintenanceTarget == null
                        ? null
                        : () => _openMaintenance(maintenanceTarget),
                    icon: const Icon(Icons.admin_panel_settings_outlined),
                    label: Text(t('Workstation maintenance',
                        'Обслуживание рабочих станций')),
                  ),
                DropdownButton<String>(
                  value: _statusFilter,
                  onChanged: (value) {
                    _statusFilter = value!;
                    _selected = null;
                    _load(reset: true);
                  },
                  items: [
                    for (final entry in {
                      'all': t('All agent statuses', 'Все статусы агента'),
                      'online': t('Agent reporting', 'Агент на связи'),
                      'offline':
                          t('Stale agent status', 'Статус агента устарел'),
                      'no_agent': t('No agent', 'Без агента'),
                    }.entries)
                      DropdownMenuItem(
                          value: entry.key, child: Text(entry.value)),
                  ],
                ),
                PopupMenuButton<String>(
                    tooltip: t('Sort', 'Сортировка'),
                    icon: const Icon(Icons.sort),
                    onSelected: (field) {
                      _sort = field;
                      _load(reset: true);
                    },
                    itemBuilder: (_) => [
                          PopupMenuItem(
                              value: 'hostname',
                              child: Text(t('Hostname', 'Имя ПК'))),
                          PopupMenuItem(
                              value: 'heartbeat',
                              child:
                                  Text(t('Last heartbeat', 'Последняя связь'))),
                        ]),
                PopupMenuButton<String>(
                    tooltip: t('Columns', 'Колонки'),
                    icon: const Icon(Icons.view_column_outlined),
                    onSelected: (field) => setState(() {
                          if (!_columns.add(field)) _columns.remove(field);
                        }),
                    itemBuilder: (_) => [
                          for (final column in {
                            'user': t('User', 'Пользователь'),
                            'status': t('Agent status', 'Статус агента'),
                            'id': 'YES Desk ID'
                          }.entries)
                            CheckedPopupMenuItem(
                                value: column.key,
                                checked: _columns.contains(column.key),
                                child: Text(column.value)),
                        ]),
                if (sync != null)
                  Text(
                      'AD · ${sync['result'] == 'ok' ? t('Synced', 'Синхронизировано') : t('Sync failed', 'Ошибка синхронизации')} · ${formatYesDeskTime(sync['successful_at'] ?? sync['attempted_at'], seconds: true)}'),
              ]))),
      if (_notice != null) Text(_notice!),
      Expanded(child: LayoutBuilder(builder: (context, bounds) {
        final list = rows.isEmpty
            ? Center(
                child: Text(t('No devices found.', 'Устройства не найдены.')))
            : widget.tiles
                ? GridView.builder(
                    key: const PageStorageKey('managed-catalog'),
                    controller: _catalogScroll,
                    itemCount: rows.length,
                    gridDelegate:
                        const SliverGridDelegateWithMaxCrossAxisExtent(
                            maxCrossAxisExtent: 300, mainAxisExtent: 90),
                    itemBuilder: (_, index) =>
                        Card(child: _record(rows[index])))
                : widget.query.trim().isEmpty
                    ? ListView.builder(
                        key: const PageStorageKey('managed-catalog'),
                        controller: _catalogScroll,
                        itemCount: _directory.length,
                        itemBuilder: (_, index) => _directoryRow(index))
                    : ListView.builder(
                        key: const PageStorageKey('managed-catalog'),
                        controller: _catalogScroll,
                        itemCount: rows.length,
                        itemBuilder: (_, index) => _record(rows[index]));
        final narrow = bounds.maxWidth <
            MediaQuery.textScalerOf(context).scale(_treeVisible ? 900 : 690);
        final catalog = !_treeVisible
            ? list
            : narrow
                ? Column(children: [
                    Expanded(child: _tree(hotels)),
                    Expanded(flex: 2, child: list),
                  ])
                : Row(children: [
                    SizedBox(width: 180, child: _tree(hotels)),
                    const VerticalDivider(width: 1),
                    Expanded(child: list),
                  ]);
        final selected = _selected == null ? null : _rows[_rowKey(_selected!)];
        if (selected == null) return catalog;
        final split = !_expanded && !narrow;
        final max = (bounds.maxWidth - (_treeVisible ? 424 : 288))
            .clamp(380.0, double.infinity);
        final width = (_width ?? bounds.maxWidth * 0.53).clamp(380.0, max);
        return Row(children: [
          Expanded(
              child: Offstage(
                  offstage: !split,
                  child: split ? catalog : const SizedBox.shrink())),
          SizedBox(
              width: split ? 8 : 0,
              child: MouseRegion(
                  cursor: SystemMouseCursors.resizeColumn,
                  child: GestureDetector(
                    key: const ValueKey('computer-card-divider'),
                    behavior: HitTestBehavior.opaque,
                    onHorizontalDragUpdate: (event) => setState(() {
                      _width =
                          ((_width ?? width).clamp(380.0, max) - event.delta.dx)
                              .clamp(380.0, max);
                    }),
                    onHorizontalDragEnd: (_) => WorkspaceUi.write(
                        _widthKey, (_width ?? width).round().toString()),
                    child: const VerticalDivider(width: 8),
                  ))),
          SizedBox(
              width: split ? width : bounds.maxWidth,
              child: _details(selected)),
        ]);
      })),
      if (_catalogLoading) const LinearProgressIndicator(),
      if (error != null)
        TextButton(
          onPressed: _load,
          child: Text(t(
              'Directory unavailable. Retry', 'Каталог недоступен. Повторить')),
        ),
    ]);
  }
}

class _DeviceAudit extends StatefulWidget {
  const _DeviceAudit({super.key, required this.load, required this.text});

  final Future<dynamic> Function(Map<String, String>) load;
  final String Function(String, String) text;

  @override
  State<_DeviceAudit> createState() => _DeviceAuditState();
}

class _DeviceAuditState extends State<_DeviceAudit> {
  late Future<dynamic> _entries = widget.load(_query());
  static const _pageSize = 50;
  int _offset = 0;
  bool _technical = false;
  bool _exporting = false;
  String _operator = '';
  String _category = '';
  String _result = '';
  DateTimeRange? _period;

  String t(String en, String ru) => widget.text(en, ru);

  Map<String, String> _query({int? offset, int limit = _pageSize + 1}) => {
        'offset': (offset ?? _offset).toString(),
        'limit': limit.toString(),
        'technical': _technical.toString(),
        if (_operator.isNotEmpty) 'operator': _operator,
        if (_category.isNotEmpty) 'category': _category,
        if (_result.isNotEmpty) 'result': _result,
        if (_period case final DateTimeRange range) ...{
          'since': range.start.toUtc().toIso8601String(),
          'until': DateTime(range.end.year, range.end.month, range.end.day + 1)
              .toUtc()
              .toIso8601String(),
        },
      };

  void _reload([int offset = 0]) {
    setState(() {
      _offset = offset;
      _entries = widget.load(_query());
    });
  }

  Future<void> _export() async {
    if (_exporting) return;
    final query = _query(offset: 0, limit: 100);
    query.putIfAbsent('until', () => DateTime.now().toUtc().toIso8601String());
    setState(() => _exporting = true);
    try {
      final destination = await FilePicker.platform.saveFile(
        fileName: 'yesdesk-audit.csv',
        type: FileType.custom,
        allowedExtensions: ['csv'],
      );
      if (destination == null || !mounted) return;
      String cell(Object? value) {
        final text = value?.toString() ?? '';
        final safe =
            RegExp(r'^\s*[=+\-@]|^[\t\r\n]').hasMatch(text) ? "'$text" : text;
        return '"${safe.replaceAll('"', '""')}"';
      }

      final lines = <String>[
        [
          t('Operator', 'Оператор'),
          t('Time', 'Время'),
          t('Action', 'Действие'),
          t('Target', 'Цель'),
          t('Result', 'Результат')
        ].map(cell).join(','),
      ];
      for (var offset = 0; mounted; offset += 100) {
        final page =
            await widget.load({...query, 'offset': offset.toString()}) as List;
        for (final entry in page.cast<Map>()) {
          lines.add([
            entry['actor_display_name'] ?? entry['actor'],
            entry['recorded_at'],
            entry['action'],
            entry['target'],
            entry['outcome']
          ].map(cell).join(','));
        }
        if (page.length < 100) break;
      }
      if (mounted)
        await File(destination)
            .writeAsString('\uFEFF${lines.join('\r\n')}\r\n');
    } catch (_) {
      if (mounted)
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(
            content: Text(t(
                'Audit export failed.', 'Не удалось экспортировать журнал.'))));
    } finally {
      if (mounted) setState(() => _exporting = false);
    }
  }

  Widget _filter(String value, Map<String, String> items,
          ValueChanged<String> change) =>
      DropdownButton<String>(
        value: value,
        items: [
          for (final item in items.entries)
            DropdownMenuItem(value: item.key, child: Text(item.value))
        ],
        onChanged: (value) {
          if (value == null) return;
          change(value);
          _reload();
        },
      );

  @override
  Widget build(BuildContext context) => Column(children: [
        Wrap(
            spacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              SizedBox(
                  width: 175,
                  child: TextField(
                    maxLength: 128,
                    decoration: InputDecoration(
                        labelText: t('Operator', 'Оператор'), counterText: ''),
                    onSubmitted: (value) {
                      _operator = value.trim();
                      _reload();
                    },
                  )),
              _filter(
                  _category,
                  {
                    '': t('All categories', 'Все категории'),
                    'connection': t('Connections', 'Подключения'),
                    'files': t('Files', 'Файлы'),
                    'terminal': t('Terminal', 'Терминал'),
                    'software': t('Programs', 'Программы'),
                    'processes': t('Processes', 'Процессы'),
                    'services': t('Services', 'Службы'),
                    'sessions': t('Sessions', 'Сеансы'),
                    'power': t('Power', 'Питание'),
                    'policy': t('Policies', 'Политики'),
                    'other': t('Other', 'Прочее'),
                  },
                  (value) => _category = value),
              _filter(
                  _result,
                  {
                    '': t('All results', 'Все результаты'),
                    'authorized': t('Authorized', 'Разрешено'),
                    'started': t('Started', 'Начато'),
                    'completed': t('Completed', 'Завершено'),
                    'failed': t('Error', 'Ошибка'),
                    'denied': t('Denied', 'Отказано'),
                    'unconfirmed': t('Unconfirmed', 'Не подтверждено'),
                  },
                  (value) => _result = value),
              TextButton(
                onPressed: () async {
                  final now = DateTime.now();
                  final period = await showDateRangePicker(
                    context: context,
                    firstDate: DateTime(2020),
                    lastDate: now,
                    initialDateRange: _period,
                  );
                  if (mounted && period != null) {
                    _period = period;
                    _reload();
                  }
                },
                child: Text(_period == null
                    ? t('Period', 'Период')
                    : "${MaterialLocalizations.of(context).formatShortDate(_period!.start)} – ${MaterialLocalizations.of(context).formatShortDate(_period!.end)}"),
              ),
              if (_period != null)
                IconButton(
                    icon: const Icon(Icons.clear),
                    tooltip: t('Clear period', 'Сбросить период'),
                    onPressed: () {
                      _period = null;
                      _reload();
                    }),
              FilterChip(
                label: Text(t('Technical events', 'Технические события')),
                selected: _technical,
                onSelected: (value) {
                  _technical = value;
                  _reload();
                },
              ),
              IconButton(
                  icon: const Icon(Icons.refresh),
                  tooltip: t('Refresh', 'Обновить'),
                  onPressed: () => _reload(_offset)),
              TextButton(
                  onPressed: _exporting ? null : _export,
                  child: Text(t('Export CSV', 'Экспорт CSV'))),
            ]),
        if (_exporting) const LinearProgressIndicator(),
        Expanded(
            child: FutureBuilder<dynamic>(
          future: _entries,
          builder: (_, state) {
            if (state.connectionState == ConnectionState.waiting)
              return const Center(child: CircularProgressIndicator());
            if (state.hasError)
              return Center(
                  child: Text(t('Action log unavailable.',
                      'Журнал действий недоступен.')));
            final entries = state.data as List? ?? [];
            return Column(children: [
              if (entries.isEmpty)
                Text(t('No matching actions.',
                    'Нет действий по выбранным фильтрам.')),
              Expanded(
                  child: ListView.builder(
                itemCount:
                    entries.length > _pageSize ? _pageSize : entries.length,
                itemBuilder: (_, index) {
                  final entry = entries[index] as Map;
                  final outcome = entry['outcome']?.toString() ?? '';
                  final details = RegExp(
                          r'(?:^|:)(code|win32|exit|session|pid|service)=([^:]+)')
                      .allMatches(outcome);
                  return ExpansionTile(
                    title: Text(
                        corporateAuditLabel(entry, t, includeDetails: false)),
                    subtitle: Text([
                      entry['actor_display_name'] ?? entry['actor'],
                      formatYesDeskTime(entry['recorded_at'], seconds: true),
                      for (final detail in details)
                        if (detail[1] == 'code')
                          windowsAdminError(WindowsAdminFailure(detail[2]!), t)
                        else if (detail[1] == 'win32')
                          'Win32 ${detail[2]}'
                        else if (detail[1] == 'session')
                          "${t('Session', 'Сеанс')} ${detail[2]}"
                        else if (detail[1] == 'pid')
                          "PID ${detail[2]}"
                        else if (detail[1] == 'service')
                          detail[2]
                        else
                          "${t('Exit code', 'Код завершения')} ${detail[2]}",
                    ].whereType<String>().join(' · ')),
                    children: [
                      ListTile(
                        title: Text(
                            t('Technical details', 'Технические подробности')),
                        subtitle: SelectableText(
                            "${entry['action']}\n${entry['target']}\n$outcome"),
                      )
                    ],
                  );
                },
              )),
              Wrap(children: [
                TextButton(
                    onPressed: _offset == 0
                        ? null
                        : () => _reload(_offset - _pageSize),
                    child: Text(t('Previous', 'Назад'))),
                TextButton(
                    onPressed: entries.length <= _pageSize
                        ? null
                        : () => _reload(_offset + _pageSize),
                    child: Text(t('Next', 'Далее'))),
              ]),
            ]);
          },
        )),
      ]);
}
