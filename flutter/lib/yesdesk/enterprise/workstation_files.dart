import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:desktop_drop/desktop_drop.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:path/path.dart' as p;

import '../date_time.dart';
import 'corporate_session.dart';
import 'windows_admin.dart';

class WorkstationFiles extends StatefulWidget {
  const WorkstationFiles({
    super.key,
    required this.admin,
    required this.text,
    required this.active,
    this.session,
    this.workstationName,
  });

  final WindowsAdmin admin;
  final String Function(String, String) text;
  final bool active;
  final CorporateSession? session;
  final String? workstationName;

  @override
  State<WorkstationFiles> createState() => _WorkstationFilesState();
}

typedef _Folder = ({String drive, List<String> path});
typedef _LocalSource = ({String path, bool directory});
typedef _RemoteSource = ({String name, bool directory});

class _WorkstationFilesState extends State<WorkstationFiles> {
  bool _split = false;
  bool _bothRemote = false;
  final _remote = GlobalKey<_FilePaneState>();
  final _local = GlobalKey<_LocalFilePaneState>();
  final _folders = <int, ValueNotifier<_Folder?>>{
    0: ValueNotifier(null),
    1: ValueNotifier(null),
  };

  @override
  void dispose() {
    for (final folder in _folders.values) {
      folder.dispose();
    }
    super.dispose();
  }

  Widget _pane(int side) => _FilePane(
        key: side == 0 ? _remote : const ValueKey(1),
        admin: widget.admin,
        text: widget.text,
        active: widget.active,
        folder: _folders[side]!,
        session: widget.session,
        destination: _split && _bothRemote ? _folders[1 - side] : null,
        localPeer: _split && !_bothRemote && widget.session != null,
        workstationName: widget.workstationName,
      );

  @override
  Widget build(BuildContext context) {
    final t = widget.text;
    return Column(children: [
      Wrap(
        alignment: WrapAlignment.end,
        spacing: 8,
        children: [
          if (_split)
            TextButton(
              onPressed: !widget.active
                  ? null
                  : () => setState(() {
                        _bothRemote = !_bothRemote;
                        _folders[1]!.value = null;
                      }),
              child: Text(_bothRemote
                  ? t('Show operator computer', 'Показать компьютер оператора')
                  : t('Show second remote pane',
                      'Показать вторую удалённую панель')),
            ),
          TextButton.icon(
            onPressed: !widget.active
                ? null
                : () => setState(() {
                      _split = !_split;
                      if (!_split) _folders[1]!.value = null;
                    }),
            icon: const Icon(Icons.view_column_outlined),
            label: Text(_split
                ? t('One pane', 'Одна панель')
                : t('Two panes', 'Две панели')),
          ),
        ],
      ),
      Expanded(
        child: Row(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          if (_split && !_bothRemote) ...[
            Expanded(
              child: _LocalFilePane(
                key: _local,
                text: t,
                active: widget.active,
                onDownload: (entry, folder) async {
                  await _remote.currentState?._downloadToLocal(entry, folder);
                  await _local.currentState?._refresh();
                },
                onUpload: (entry) async =>
                    await _remote.currentState?._upload([entry.path]),
              ),
            ),
            const VerticalDivider(width: 1),
          ],
          Expanded(child: _pane(0)),
          if (_split && _bothRemote) ...[
            const VerticalDivider(width: 1),
            Expanded(child: _pane(1)),
          ],
        ]),
      ),
    ]);
  }
}

class _LocalFilePane extends StatefulWidget {
  const _LocalFilePane({
    super.key,
    required this.text,
    required this.active,
    required this.onDownload,
    required this.onUpload,
  });

  final String Function(String, String) text;
  final bool active;
  final Future<void> Function(_RemoteSource, String) onDownload;
  final Future<void> Function(_LocalSource) onUpload;

  @override
  State<_LocalFilePane> createState() => _LocalFilePaneState();
}

class _LocalFilePaneState extends State<_LocalFilePane> {
  String? _folder;
  List<_LocalSource> _entries = [];
  bool _loading = false;
  bool _denied = false;

  Future<void> _refresh([String? next]) async {
    final path = next ?? _folder;
    if (path == null || !mounted || !widget.active || _loading) return;
    setState(() {
      _loading = true;
      _denied = false;
      _folder = path;
      _entries = [];
    });
    try {
      final entries = await Directory(path)
          .list(followLinks: false)
          .where((entry) => entry is File || entry is Directory)
          .map((entry) => (path: entry.path, directory: entry is Directory))
          .toList();
      entries.sort((a, b) => a.directory == b.directory
          ? p
              .basename(a.path)
              .toLowerCase()
              .compareTo(p.basename(b.path).toLowerCase())
          : a.directory
              ? -1
              : 1);
      if (mounted) setState(() => _entries = entries);
    } on FileSystemException {
      if (mounted) setState(() => _denied = true);
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _pickFolder() async {
    final path = await FilePicker.platform.getDirectoryPath();
    if (path != null && mounted) await _refresh(path);
  }

  @override
  Widget build(BuildContext context) {
    final t = widget.text;
    final folder = _folder;
    final enabled = widget.active && !_loading;
    return DragTarget<_RemoteSource>(
      onWillAcceptWithDetails: (_) => enabled && folder != null && !_denied,
      onAcceptWithDetails: (details) =>
          unawaited(widget.onDownload(details.data, folder!)),
      builder: (context, candidates, _) => ColoredBox(
        color: candidates.isEmpty
            ? Colors.transparent
            : Theme.of(context).colorScheme.primary.withOpacity(0.08),
        child: Padding(
          padding: const EdgeInsets.all(12),
          child:
              Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(t('Operator computer', 'Компьютер оператора')),
            Wrap(
              children: [
                TextButton(
                  onPressed: enabled ? _pickFolder : null,
                  child:
                      Text(t('Choose local folder', 'Выбрать локальную папку')),
                ),
                if (folder != null && p.dirname(folder) != folder)
                  IconButton(
                    tooltip: t('Up one folder', 'На уровень выше'),
                    onPressed:
                        enabled ? () => _refresh(p.dirname(folder)) : null,
                    icon: const Icon(Icons.arrow_upward),
                  ),
                if (folder != null)
                  IconButton(
                    tooltip: t('Refresh', 'Обновить'),
                    onPressed: enabled ? _refresh : null,
                    icon: const Icon(Icons.refresh),
                  ),
              ],
            ),
            if (folder != null) SelectableText(folder),
            if (_loading) const LinearProgressIndicator(),
            if (_denied)
              Text(t('Cannot open this local folder.',
                  'Не удалось открыть локальную папку.')),
            Expanded(
              child: ListView.builder(
                itemCount: _entries.length,
                itemBuilder: (_, index) {
                  final item = _entries[index];
                  final name = p.basename(item.path);
                  return Draggable<_LocalSource>(
                    data: item,
                    maxSimultaneousDrags: enabled ? 1 : 0,
                    feedback: Material(child: Chip(label: Text(name))),
                    child: ListTile(
                      dense: true,
                      leading: Icon(item.directory
                          ? Icons.folder_outlined
                          : Icons.insert_drive_file_outlined),
                      title: Text(name),
                      onTap: enabled && item.directory
                          ? () => _refresh(item.path)
                          : null,
                      trailing: IconButton(
                        tooltip: t('Send to workstation',
                            'Отправить на рабочую станцию'),
                        onPressed: enabled ? () => widget.onUpload(item) : null,
                        icon: const Icon(Icons.upload_file_outlined),
                      ),
                    ),
                  );
                },
              ),
            ),
          ]),
        ),
      ),
    );
  }
}

class _FilePane extends StatefulWidget {
  const _FilePane({
    super.key,
    required this.admin,
    required this.text,
    required this.active,
    required this.folder,
    required this.destination,
    required this.localPeer,
    required this.workstationName,
    this.session,
  });

  final WindowsAdmin admin;
  final String Function(String, String) text;
  final bool active;
  final CorporateSession? session;
  final ValueNotifier<_Folder?> folder;
  final ValueNotifier<_Folder?>? destination;
  final bool localPeer;
  final String? workstationName;

  @override
  State<_FilePane> createState() => _FilePaneState();
}

class _FilePaneState extends State<_FilePane> {
  List<String> _drives = [];
  List<String> _path = [];
  List<Map> _entries = [];
  String? _drive;
  String? _error;
  DateTime? _received;
  bool _truncated = false;
  int? _nextOffset;
  bool _writableScope = true;
  bool _showHidden = true;
  bool _busy = false;
  final _selected = <String>{};
  String? _notice;

  static const _defaultFileLimit = 64 * 1024 * 1024;
  static const _textLimit = 10 * 1024 * 1024;
  int _fileLimit = _defaultFileLimit;
  Completer<void>? _cancelTransfer;
  double? _progress;
  String? _transferLabel;
  int _rate = 0;
  bool _cancelled = false;

  void _stopTransfer() {
    _cancelled = true;
    final cancel = _cancelTransfer;
    if (cancel != null && !cancel.isCompleted) cancel.complete();
  }

  @override
  void dispose() {
    _stopTransfer();
    super.dispose();
  }

  String t(String en, String ru) => widget.text(en, ru);

  @override
  void didUpdateWidget(covariant _FilePane oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.active && !widget.active) {
      _stopTransfer();
      _drives = [];
      _drive = null;
      _path = [];
      _entries = [];
      _received = null;
      _error = null;
      _truncated = false;
      _nextOffset = null;
      _writableScope = true;
      _selected.clear();
      _notice = null;
      widget.folder.value = null;
    }
  }

  Future<void> _browse(
      [String? drive, List<String> path = const [], int? offset]) async {
    if (_busy || !widget.active) return;
    setState(() {
      _busy = true;
      _error = null;
      _selected.clear();
    });
    try {
      final status = await widget.admin.agentStatus();
      if (!mounted || !widget.active) return;
      if (status['file_operator_browser'] != true) {
        widget.folder.value = null;
        setState(() {
          _entries = [];
          _drives = [];
          _path = [];
          _drive = null;
          _received = null;
          _truncated = false;
          _nextOffset = null;
          _writableScope = true;
          _error = t(
              'File browsing is unavailable. Check Agent connectivity, version and AD permissions.',
              'Просмотр файлов недоступен. Проверьте подключение и версию агента и права AD.');
        });
        return;
      }
      final limit = status['file_transfer_limit'];
      _fileLimit = limit is int && limit > 0 ? limit : _defaultFileLimit;
      final data = await widget.admin.read(
        'file_list',
        '',
        () => mounted && widget.active,
        {
          if (drive != null) ...{'drive': drive, 'components': path},
          if (offset != null) 'offset': offset
        },
      );
      if (!mounted || !widget.active) return;
      final entries = {
        if (offset != null)
          for (final item in _entries) item['name']: item,
        for (final item in (data['entries'] as List? ?? []).cast<Map>())
          item['name']: item,
      }.values.toList()
        ..sort((a, b) {
          if (a['directory'] != b['directory'])
            return a['directory'] == true ? -1 : 1;
          return (a['name'] as String)
              .toLowerCase()
              .compareTo((b['name'] as String).toLowerCase());
        });
      widget.folder.value = drive == null ? null : (drive: drive, path: path);
      setState(() {
        if (drive == null) _drives = (data['drives'] as List).cast<String>();
        _drive = drive;
        _path = path;
        _entries = entries;
        _received = DateTime.now();
        _truncated = data['truncated'] == true;
        _nextOffset = data['next_offset'] as int?;
        _writableScope = data['writable_scope'] != false;
      });
    } catch (error) {
      if (!mounted || !widget.active) return;
      setState(() {
        if (offset == null ||
            error is CorporateApiError && error.statusCode == 403) {
          widget.folder.value = null;
          _entries = [];
          _nextOffset = null;
        }
        _received = null;
        _error = error is CorporateApiError && error.statusCode == 403
            ? t('File access was denied.', 'Доступ к файлам запрещён.')
            : windowsAdminError(error, t);
      });
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  String _actionLabel(String action) => switch (action) {
        'mkdir' => t('New folder', 'Создать папку'),
        'rename' => t('Rename', 'Переименовать'),
        'copy' => t('Copy', 'Копировать'),
        'move' => t('Move', 'Переместить'),
        _ => t('Delete', 'Удалить'),
      };

  Future<Map<String, String>?> _prompt(
      String action, List<String> names) async {
    final transfer = action == 'move' || action == 'copy';
    final needsName = action != 'delete';
    var target = action == 'mkdir' || action == 'delete' ? '' : names.single;
    final other = widget.destination?.value;
    var destinationDrive = other?.drive ?? _drive!;
    var folder = (other?.path ?? _path).join('\\');
    return showDialog<Map<String, String>>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(_actionLabel(action)),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (!needsName)
              Text(t(
                  'Permanently delete the selected items (${names.length})? Folder contents will also be deleted.',
                  'Удалить выбранные записи без возможности восстановления (${names.length})? Содержимое папок также будет удалено.')),
            if (needsName)
              TextFormField(
                initialValue: target,
                autofocus: true,
                maxLength: 240,
                decoration: InputDecoration(labelText: t('Name', 'Название')),
                onChanged: (value) => target = value,
              ),
            if (transfer) ...[
              DropdownButtonFormField<String>(
                value: destinationDrive,
                decoration: InputDecoration(
                    labelText: t('Destination drive', 'Диск назначения')),
                items: [
                  for (final drive in {..._drives, destinationDrive})
                    DropdownMenuItem(value: drive, child: Text('$drive:')),
                ],
                onChanged: (value) {
                  if (value != null) destinationDrive = value;
                },
              ),
              TextFormField(
                initialValue: folder,
                maxLength: 3500,
                decoration: InputDecoration(
                    labelText: t('Folder relative to the drive root',
                        'Папка относительно корня диска')),
                onChanged: (value) => folder = value,
              ),
            ],
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(t('Cancel', 'Отмена')),
          ),
          FilledButton(
            onPressed: () {
              if (needsName && target.isEmpty) return;
              Navigator.pop(context, {
                'name': target,
                'folder': folder,
                'drive': destinationDrive
              });
            },
            child: Text(t('Confirm', 'Подтвердить')),
          ),
        ],
      ),
    );
  }

  Future<void> _change(String action, List<String> names) async {
    final drive = _drive;
    final path = List<String>.of(_path);
    if (drive == null || _busy || !widget.active || !_writableScope) return;
    final options = await _prompt(action, names);
    if (!mounted || !widget.active || _busy || options == null) return;
    final folder = options['folder']!;
    final entries = action == 'mkdir' ? [options['name']!] : names;
    setState(() {
      _busy = true;
      _error = null;
      _notice = null;
    });
    String? failure;
    var completed = 0;
    try {
      for (final name in entries) {
        if (!mounted || !widget.active) return;
        await widget.admin
            .read('file_change', '', () => mounted && widget.active, {
          'drive': drive,
          'components': path,
          'action': action,
          if (action == 'delete' || action == 'move' || action == 'copy')
            'recursive': true,
          'name': name,
          if (action == 'rename' || action == 'copy' || action == 'move')
            'destination': options['name']!,
          if (action == 'copy' || action == 'move') ...{
            'destination_drive': options['drive']!,
            'destination_components':
                folder.isEmpty ? <String>[] : folder.split('\\'),
          },
        });
        completed++;
      }
    } catch (error) {
      failure = windowsAdminError(error, t);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
    if (!mounted || !widget.active) return;
    await _browse(drive, path);
    if (!mounted || !widget.active) return;
    setState(() {
      _notice = completed == 0
          ? null
          : t('Items changed: $completed', 'Изменено записей: $completed');
      if (failure != null) _error = failure;
    });
  }

  Future<bool> _confirm(String title, String message) async =>
      await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(title),
          content: Text(message),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: Text(t('Cancel', 'Отмена')),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(t('Confirm', 'Подтвердить')),
            ),
          ],
        ),
      ) ==
      true;

  Future<void> _uploadPicker() async {
    final chosen = await FilePicker.platform.pickFiles(allowMultiple: true);
    if (!mounted || chosen == null) return;
    await _upload(chosen.paths.whereType<String>().toList());
  }

  Future<void> _upload(List<String> localPaths) async {
    if (!mounted ||
        !widget.active ||
        _busy ||
        !_writableScope ||
        _drive == null ||
        widget.session == null ||
        localPaths.isEmpty) return;
    if (localPaths.length > 16) {
      setState(
          () => _error = t('Select up to 16 files.', 'Выберите до 16 файлов.'));
      return;
    }
    if (!await _confirm(
        t('Upload files', 'Загрузить файлы'),
        t('Upload ${localPaths.length} selected files to this folder?',
            'Загрузить выбранные файлы в эту папку (${localPaths.length})?')))
      return;
    if (!mounted || _busy || !widget.active) return;
    await _transfer((drive, parent, session, cancel, progress) async {
      var remaining = 1024;
      bool active() => mounted && widget.active && !_cancelled;

      Future<void> send(String source, List<String> folder, int depth) async {
        if (!active()) return;
        if (--remaining < 0 || depth > 32)
          throw const WindowsAdminFailure('file_tree_limit');
        final name = p.basename(source);
        final type = await FileSystemEntity.type(source, followLinks: false);
        if (!active()) return;
        if (type == FileSystemEntityType.directory) {
          await widget.admin.read('file_change', '', active, {
            'drive': drive,
            'components': folder,
            'action': 'mkdir',
            'name': name,
          });
          await for (final child
              in Directory(source).list(followLinks: false)) {
            if (!active()) return;
            await send(child.path, [...folder, name], depth + 1);
          }
          return;
        }
        if (type != FileSystemEntityType.file) {
          throw const WindowsAdminFailure('file_scope');
        }
        final existing = depth == 0 &&
            _entries.any((row) =>
                (row['name'] as String).toLowerCase() == name.toLowerCase());
        Future<bool> confirmOverwrite() => _confirm(
            t('Replace file', 'Заменить файл'),
            t('Replace $name in this folder?', 'Заменить $name в этой папке?'));
        if (existing && !await confirmOverwrite()) return;
        if (!active()) return;
        try {
          await _uploadFile(
              File(source), name, drive, folder, session, cancel, progress,
              overwrite: existing);
        } on WindowsAdminFailure catch (error) {
          if (existing || error.code != 'file_conflict' || !active()) rethrow;
          // The matching file may be on a page the operator has not loaded.
          if (await confirmOverwrite() && active()) {
            await _uploadFile(
                File(source), name, drive, folder, session, cancel, progress,
                overwrite: true);
          }
        }
      }

      for (final source in localPaths) {
        if (!active()) return;
        await send(source, parent, 0);
      }
    });
  }

  Future<void> _uploadFile(
      File source,
      String name,
      String drive,
      List<String> parent,
      CorporateSession session,
      Future<void> cancel,
      void Function(double, int) progress,
      {required bool overwrite,
      String? expectedSha256}) async {
    final size = await source.length();
    if (size > _fileLimit) throw const WindowsAdminFailure('file_too_large');
    if (!mounted || _cancelled || !widget.active) return;
    setState(() => _transferLabel = name);
    await widget.admin.transferPath({
      'drive': drive,
      'components': parent,
      'direction': 'upload',
      'name': name,
      'size': size,
      'overwrite': overwrite,
      if (expectedSha256 != null) 'expected_sha256': expectedSha256,
    },
        active: () => mounted && widget.active && !_cancelled,
        cancelled: cancel,
        prepare: (route) async {
          await session.uploadInstaller('$route/upload', source, {},
              cancelled: cancel,
              onProgress: (fraction) =>
                  progress(fraction, (fraction * size).round()));
        });
  }

  Future<void> _downloadToLocal(_RemoteSource source, String folder) async {
    if (!mounted ||
        !widget.active ||
        _busy ||
        _drive == null ||
        widget.session == null) return;
    if (!await _confirm(
        t('Download to operator computer', 'Скачать на компьютер оператора'),
        t('Download ${source.name} to the selected local folder?',
            'Скачать ${source.name} в выбранную локальную папку?'))) return;
    if (!mounted || !widget.active) return;

    await _transfer((drive, parent, session, cancel, progress) async {
      bool active() => mounted && widget.active && !_cancelled;
      var remaining = 1024;

      Future<void> receive(
          _RemoteSource entry, List<String> from, String to, int depth) async {
        if (!active()) return;
        if (--remaining < 0 || depth > 32)
          throw const WindowsAdminFailure('file_tree_limit');
        if (!_safeLocalName(entry.name))
          throw const WindowsAdminFailure('file_scope');
        final destination = p.join(to, entry.name);
        final existing =
            await FileSystemEntity.type(destination, followLinks: false);
        if (!active()) return;
        if (entry.directory) {
          if (existing != FileSystemEntityType.notFound) {
            throw const WindowsAdminFailure('file_conflict');
          }
          final stage = await Directory(to).createTemp('.yesdesk-');
          try {
            final directory =
                await Directory(p.join(stage.path, 'folder')).create();
            final path = [...from, entry.name];
            int? offset;
            do {
              if (!active()) return;
              final page = await widget.admin.read('file_list', '', active, {
                'drive': drive,
                'components': path,
                if (offset != null) 'offset': offset,
              });
              for (final item in (page['entries'] as List).cast<Map>()) {
                if (!active()) return;
                final childDirectory = item['directory'] == true;
                if (childDirectory
                    ? item['browse'] == false
                    : !_canRead(item)) {
                  throw const WindowsAdminFailure('file_scope');
                }
                await receive(
                    (name: item['name'] as String, directory: childDirectory),
                    path,
                    directory.path,
                    depth + 1);
              }
              final next = page['next_offset'] as int?;
              if (next != null && next <= (offset ?? 0) ||
                  next == null && page['truncated'] == true) {
                throw const WindowsAdminFailure('invalid_response');
              }
              offset = next;
            } while (offset != null);
            if (!active()) return;
            if (await FileSystemEntity.type(destination, followLinks: false) !=
                FileSystemEntityType.notFound) {
              throw const WindowsAdminFailure('file_conflict');
            }
            await directory.rename(destination);
          } finally {
            await stage.delete(recursive: true);
          }
          return;
        }

        if (existing == FileSystemEntityType.file &&
            !await _confirm(
                t('Replace file', 'Заменить файл'),
                t('Replace ${entry.name} on this computer?',
                    'Заменить ${entry.name} на этом компьютере?'))) return;
        if (existing != FileSystemEntityType.file &&
            existing != FileSystemEntityType.notFound) {
          throw const WindowsAdminFailure('file_conflict');
        }
        if (!active()) return;
        setState(() => _transferLabel = entry.name);
        final route = await widget.admin.transferPath({
          'drive': drive,
          'components': from,
          'direction': 'download',
          'name': entry.name,
        }, active: active, cancelled: cancel);
        if (active()) {
          await session.downloadWorkstationFile(route, File(destination),
              cancelled: cancel,
              maxBytes: _fileLimit,
              onProgress: progress,
              replace: existing == FileSystemEntityType.file);
        }
      }

      await receive(source, parent, folder, 0);
    });
  }

  bool _safeLocalName(String name) =>
      name.isNotEmpty &&
      name != '.' &&
      name != '..' &&
      name == name.trim() &&
      !name.endsWith('.') &&
      !RegExp(r'[\x00-\x1f\\/:<>|"?*]').hasMatch(name) &&
      !RegExp(r'^(CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])$',
              caseSensitive: false)
          .hasMatch(name.split('.').first.trimRight());

  bool _canRead(Map item) =>
      item['readable'] == true ||
      item['readable'] == null && item['operable'] != false;

  Future<void> _download(String name, {bool edit = false}) async {
    if (_drive == null || _busy || !widget.active || widget.session == null)
      return;
    Directory? temporary;
    String? destination;
    try {
      if (edit) {
        temporary = await Directory.systemTemp.createTemp('yesdesk-text-');
        destination = p.join(temporary.path, 'file.txt');
      } else {
        destination = await FilePicker.platform.saveFile(fileName: name);
      }
      if (!mounted || destination == null || _busy || !widget.active) return;
      final file = File(destination);
      if (!edit && await file.exists()) {
        if (!mounted ||
            !await _confirm(
                t('Replace file', 'Заменить файл'),
                t('Replace the selected local file?',
                    'Заменить выбранный локальный файл?'))) return;
      }
      if (!mounted || _busy || !widget.active) return;
      await _transfer((drive, parent, session, cancel, progress) async {
        setState(() => _transferLabel = name);
        final route = await widget.admin.transferPath({
          'drive': drive,
          'components': parent,
          'direction': 'download',
          'name': name,
        },
            active: () => mounted && widget.active && !_cancelled,
            cancelled: cancel);
        if (!mounted || !widget.active || _cancelled) return;
        await session.downloadWorkstationFile(route, file,
            cancelled: cancel, maxBytes: _fileLimit, onProgress: progress);
        if (!edit || !mounted || !widget.active || _cancelled) return;
        if (await file.length() > _textLimit)
          throw const WindowsAdminFailure('file_too_large');
        final original = await file.readAsBytes();
        final previous = utf8.decode(original);
        if (!mounted || !widget.active || _cancelled) return;
        final value = await _edit(name, previous);
        if (!mounted ||
            !widget.active ||
            _cancelled ||
            value == null ||
            value == previous) return;
        await file.writeAsString(value, flush: true);
        if (await file.length() > _textLimit)
          throw const WindowsAdminFailure('file_too_large');
        await _uploadFile(file, name, drive, parent, session, cancel, progress,
            overwrite: true,
            expectedSha256: sha256.convert(original).toString());
      });
    } catch (error) {
      if (mounted && widget.active)
        setState(() => _error = windowsAdminError(error, t));
    } finally {
      if (temporary != null) {
        try {
          await temporary.delete(recursive: true);
        } on FileSystemException {
          // A local scanner can briefly hold the temporary file open.
        }
      }
    }
  }

  Future<String?> _edit(String name, String previous) {
    var value = previous;
    return showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(name),
        content: SizedBox(
          width: 580,
          child: TextFormField(
            initialValue: previous,
            onChanged: (text) => value = text,
            minLines: 5,
            maxLines: 15,
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(t('Close', 'Закрыть')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, value),
            child: Text(t(
                'Save changes to workstation', 'Сохранить на рабочей станции')),
          ),
        ],
      ),
    );
  }

  Future<void> _transfer(
      Future<void> Function(String, List<String>, CorporateSession,
              Future<void>, void Function(double, int))
          action) async {
    final drive = _drive;
    final session = widget.session;
    if (_busy || !widget.active || drive == null || session == null) return;
    final parent = List<String>.of(_path);
    final cancel = Completer<void>();
    final watch = Stopwatch()..start();
    setState(() {
      _busy = true;
      _cancelled = false;
      _cancelTransfer = cancel;
      _rate = 0;
      _progress = null;
      _error = null;
      _notice = null;
    });
    String? errorMessage;
    try {
      await action(drive, parent, session, cancel.future, (fraction, bytes) {
        if (!mounted || !widget.active || _cancelled) return;
        final millis = watch.elapsedMilliseconds;
        setState(() {
          _progress = fraction;
          _rate = millis == 0 ? 0 : bytes * 1000 ~/ millis;
        });
      });
    } catch (error) {
      errorMessage = error is FormatException
          ? t('Invalid file or text format.',
              'Некорректный файл или формат текста.')
          : windowsAdminError(error, t);
    } finally {
      if (mounted)
        setState(() {
          _busy = false;
          _cancelTransfer = null;
          _transferLabel = null;
          _progress = null;
        });
    }
    if (!mounted || !widget.active) return;
    await _browse(drive, parent);
    if (!mounted || !widget.active) return;
    setState(() {
      if (_cancelled) {
        _notice = t('Cancellation requested. Refresh to check the final state.',
            'Запрошена отмена. Обновите список, чтобы проверить результат.');
      } else if (errorMessage != null) {
        _error = errorMessage;
      }
    });
  }

  String _size(num size) => size < 1024
      ? '$size ${t('B', 'Б')}'
      : size < 1024 * 1024
          ? '${(size / 1024).toStringAsFixed(1)} ${t('KiB', 'КиБ')}'
          : '${(size / (1024 * 1024)).toStringAsFixed(1)} ${t('MiB', 'МиБ')}';

  @override
  Widget build(BuildContext context) {
    final drive = _drive;
    final enabled = !_busy && widget.active;
    final pane = DropTarget(
      onDragDone: (detail) {
        if (enabled &&
            _writableScope &&
            drive != null &&
            widget.session != null) {
          unawaited(_upload(detail.files.map((file) => file.path).toList()));
        }
      },
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text([
              t('Remote workstation', 'Удалённая рабочая станция'),
              if (widget.workstationName case final String name
                  when name.isNotEmpty)
                name,
            ].join(' · ')),
            Wrap(
                spacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  OutlinedButton.icon(
                    onPressed: enabled ? () => _browse() : null,
                    icon: const Icon(Icons.storage_outlined),
                    label: Text(t('Local drives', 'Локальные диски')),
                  ),
                  if (drive != null)
                    IconButton(
                      tooltip: t('Up one folder', 'На уровень выше'),
                      icon: const Icon(Icons.arrow_upward),
                      onPressed: !enabled
                          ? null
                          : () => _path.isEmpty
                              ? _browse()
                              : _browse(
                                  drive, _path.sublist(0, _path.length - 1)),
                    ),
                  if (drive != null)
                    IconButton(
                      tooltip: t('Refresh', 'Обновить'),
                      icon: const Icon(Icons.refresh),
                      onPressed: enabled ? () => _browse(drive, _path) : null,
                    ),
                  if (drive != null && _writableScope && widget.session != null)
                    TextButton.icon(
                      onPressed: enabled ? _uploadPicker : null,
                      icon: const Icon(Icons.upload_file_outlined),
                      label: Text(t('Upload', 'Загрузить')),
                    ),
                  if (drive != null)
                    FilterChip(
                      label: Text(t('Hidden and system files',
                          'Скрытые и системные файлы')),
                      selected: _showHidden,
                      onSelected: enabled
                          ? (value) => setState(() {
                                _showHidden = value;
                                _selected.clear();
                              })
                          : null,
                    ),
                  if (drive != null && _writableScope)
                    TextButton.icon(
                      onPressed: enabled ? () => _change('mkdir', []) : null,
                      icon: const Icon(Icons.create_new_folder_outlined),
                      label: Text(_actionLabel('mkdir')),
                    ),
                  if (_selected.isNotEmpty)
                    TextButton.icon(
                      onPressed: enabled
                          ? () => _change('delete', _selected.toList())
                          : null,
                      icon: const Icon(Icons.delete_outline),
                      label: Text(t('Delete selected', 'Удалить выбранные')),
                    ),
                  if (_received case final received?)
                    Text(windowsUpdatedAt(received, t)),
                ]),
            if (_busy) LinearProgressIndicator(value: _progress),
            if (_cancelTransfer != null)
              Row(children: [
                Expanded(
                    child: Text([
                  if (_transferLabel != null) _transferLabel!,
                  if (_progress != null) '${(_progress! * 100).round()}%',
                  if (_rate > 0) '${_size(_rate)}/s',
                ].join(' · '))),
                TextButton(
                    onPressed: _stopTransfer,
                    child: Text(t('Cancel transfer', 'Отменить передачу'))),
              ]),
            if (_error case final error?) Text(error),
            if (_notice case final notice?) Text(notice),
            if (_nextOffset case final offset?)
              TextButton(
                onPressed: enabled ? () => _browse(drive, _path, offset) : null,
                child: Text(t('Load more entries', 'Показать ещё')),
              )
            else if (_truncated)
              Text(t('Part of this directory is displayed.',
                  'Показана часть содержимого папки.')),
            if (drive != null)
              SelectableText(
                  ['$drive:', if (_path.isEmpty) '' else ..._path].join('\\')),
            Expanded(
              child: drive == null
                  ? ListView(children: [
                      if (_received != null && _drives.isEmpty)
                        ListTile(
                            title: Text(t('No local drives available.',
                                'Нет доступных локальных дисков.'))),
                      for (final item in _drives)
                        ListTile(
                          leading: const Icon(Icons.storage_outlined),
                          title: Text('$item:\\'),
                          onTap: enabled ? () => _browse(item) : null,
                        ),
                    ])
                  : ListView(
                      children: [
                        if (_received != null && _entries.isEmpty)
                          ListTile(
                              title: Text(t('This directory is empty.',
                                  'Эта папка пуста.'))),
                        for (final item in _entries.where(
                            (item) => _showHidden || item['hidden'] != true))
                          _remoteEntry(
                              item,
                              enabled,
                              ListTile(
                                dense: true,
                                leading: Icon(item['directory'] == true
                                    ? Icons.folder_outlined
                                    : Icons.insert_drive_file_outlined),
                                title: Text(item['name'] as String),
                                subtitle: Text(item['operable'] == false
                                    ? t('Restricted by file safety policy',
                                        'Ограничено политикой безопасности файлов')
                                    : formatYesDeskTime(item['modified'])),
                                trailing: Row(
                                    mainAxisSize: MainAxisSize.min,
                                    children: [
                                      if (item['size'] case final num size)
                                        Text(_size(size)),
                                      Checkbox(
                                        value: _selected.contains(item['name']),
                                        onChanged: !enabled ||
                                                item['operable'] == false
                                            ? null
                                            : (checked) => setState(() {
                                                  final name =
                                                      item['name'] as String;
                                                  if (checked == true &&
                                                      _selected.length < 16) {
                                                    _selected.add(name);
                                                  } else {
                                                    _selected.remove(name);
                                                  }
                                                }),
                                      ),
                                      PopupMenuButton<String>(
                                        enabled: enabled &&
                                            (item['operable'] != false ||
                                                _canRead(item)),
                                        onSelected: (action) {
                                          final name = item['name'] as String;
                                          if (action == 'download' ||
                                              action == 'edit') {
                                            _download(name,
                                                edit: action == 'edit');
                                          } else {
                                            _change(action, [name]);
                                          }
                                        },
                                        itemBuilder: (_) => [
                                          if (widget.session != null &&
                                              item['directory'] != true &&
                                              _canRead(item)) ...[
                                            PopupMenuItem(
                                                value: 'download',
                                                child: Text(
                                                    t('Download', 'Скачать'))),
                                            if (item['operable'] != false &&
                                                item['size'] is num &&
                                                (item['size'] as num) <=
                                                    _textLimit)
                                              PopupMenuItem(
                                                  value: 'edit',
                                                  child: Text(t(
                                                      'Edit UTF-8 text',
                                                      'Редактировать текст UTF-8'))),
                                          ],
                                          if (item['operable'] != false)
                                            for (final action in [
                                              'rename',
                                              'move',
                                              'copy',
                                              'delete'
                                            ])
                                              PopupMenuItem(
                                                  value: action,
                                                  child: Text(
                                                      _actionLabel(action))),
                                        ],
                                      ),
                                    ]),
                                onTap: enabled &&
                                        item['directory'] == true &&
                                        item['browse'] != false
                                    ? () => _browse(drive,
                                        [..._path, item['name'] as String])
                                    : null,
                              )),
                      ],
                    ),
            ),
          ],
        ),
      ),
    );
    return DragTarget<_LocalSource>(
      onWillAcceptWithDetails: (_) =>
          enabled && _writableScope && drive != null && widget.session != null,
      onAcceptWithDetails: (details) => unawaited(_upload([details.data.path])),
      builder: (context, candidates, _) => ColoredBox(
        color: candidates.isEmpty
            ? Colors.transparent
            : Theme.of(context).colorScheme.primary.withOpacity(0.08),
        child: pane,
      ),
    );
  }

  Widget _remoteEntry(Map item, bool enabled, Widget row) {
    final directory = item['directory'] == true;
    if (!widget.localPeer ||
        !enabled ||
        (directory
            ? item['browse'] == false || item['operable'] == false
            : !_canRead(item))) {
      return row;
    }
    final name = item['name'] as String;
    return Draggable<_RemoteSource>(
      data: (name: name, directory: directory),
      feedback: Material(child: Chip(label: Text(name))),
      child: row,
    );
  }
}
