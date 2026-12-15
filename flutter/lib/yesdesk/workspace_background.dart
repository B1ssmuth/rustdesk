import 'dart:io';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../models/platform_model.dart';

final workspaceBackground = WorkspaceBackground();

class WorkspaceBackground extends ChangeNotifier {
  static const _prefix = 'yesdesk-background-';
  static const _limit = 20 * 1024 * 1024;
  static const _sources = ['standard', 'slate', 'sand', 'custom'];

  String get source {
    final value = bind.mainGetLocalOption(key: '${_prefix}source');
    return _sources.contains(value) ? value : 'standard';
  }

  double get darkness => _fraction('darkness', .15);
  double get opacity => _fraction('opacity', .35);
  String get imagePath => bind.mainGetLocalOption(key: '${_prefix}path');

  double _fraction(String key, double fallback) {
    final value = double.tryParse(bind.mainGetLocalOption(key: '$_prefix$key'));
    return value != null && value.isFinite
        ? value.clamp(0, 1).toDouble()
        : fallback;
  }

  Future<void> set(String key, String value) async {
    await bind.mainSetLocalOption(key: '$_prefix$key', value: value);
    notifyListeners();
  }

  Future<void> chooseImage() async {
    final result = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: ['jpg', 'jpeg', 'png', 'webp'],
      withReadStream: true,
    );
    if (result == null) return;
    final image = result.files.single;
    final stream = image.readStream;
    if (stream == null || image.size > _limit) throw const FormatException();
    final bytes = <int>[];
    await for (final chunk in stream) {
      if (bytes.length + chunk.length > _limit) throw const FormatException();
      bytes.addAll(chunk);
    }
    final buffer =
        await ui.ImmutableBuffer.fromUint8List(Uint8List.fromList(bytes));
    try {
      final descriptor = await ui.ImageDescriptor.encoded(buffer);
      try {
        if (descriptor.width > 8192 ||
            descriptor.height > 8192 ||
            descriptor.width * descriptor.height > 24000000) {
          throw const FormatException();
        }
      } finally {
        descriptor.dispose();
      }
    } finally {
      buffer.dispose();
    }
    final support = await getApplicationSupportDirectory();
    final directory = await Directory(p.join(support.path, 'background'))
        .create(recursive: true);
    final old = imagePath;
    final file = File(p.join(
        directory.path, '${DateTime.now().microsecondsSinceEpoch}.image'));
    await file.writeAsBytes(bytes, flush: true);
    await set('path', file.path);
    await set('source', 'custom');
    await _removeOwnedImage(old, directory.path);
  }

  Future<void> clear() async {
    final old = imagePath;
    await set('source', '');
    await set('path', '');
    await set('opacity', '');
    await set('darkness', '');
    final support = await getApplicationSupportDirectory();
    await _removeOwnedImage(old, p.join(support.path, 'background'));
  }

  Future<void> _removeOwnedImage(String path, String directory) async {
    if (p.dirname(path) == directory &&
        RegExp(r'^\d+\.image$').hasMatch(p.basename(path))) {
      try {
        await File(path).delete();
      } on FileSystemException {
        // Displaying an older image can temporarily hold the file open.
      }
    }
  }

  Widget backdrop(BuildContext context,
      {required bool preview, required Widget child}) {
    return ListenableBuilder(
      listenable: this,
      child: child,
      builder: (context, content) {
        final source = this.source;
        if (source == 'standard') return content!;
        final surface = Theme.of(context).colorScheme.surface;
        final path = imagePath;
        return Stack(fit: StackFit.expand, children: [
          if (source == 'custom' && path.isNotEmpty)
            Image.file(File(path),
                fit: BoxFit.cover,
                excludeFromSemantics: true,
                errorBuilder: (_, __, ___) => ColoredBox(color: surface))
          else
            DecoratedBox(
              decoration: BoxDecoration(
                gradient: LinearGradient(
                  begin: Alignment.topLeft,
                  end: Alignment.bottomRight,
                  colors: source == 'sand'
                      ? const [Color(0xffddd7ca), Color(0xff908778)]
                      : const [Color(0xffd5dae0), Color(0xff697482)],
                ),
              ),
            ),
          ColoredBox(color: Colors.black.withOpacity(darkness)),
          ColoredBox(
              color: surface
                  .withOpacity(preview ? 1 - opacity : 1 - opacity * .45)),
          content!,
        ]);
      },
    );
  }
}

class WorkspaceBackgroundSettings extends StatefulWidget {
  const WorkspaceBackgroundSettings({super.key, required this.text});
  final String Function(String, String) text;

  @override
  State<WorkspaceBackgroundSettings> createState() =>
      _WorkspaceBackgroundSettingsState();
}

class _WorkspaceBackgroundSettingsState
    extends State<WorkspaceBackgroundSettings> {
  bool _busy = false;
  String? _error;

  Future<void> _change(Future<void> Function() action) async {
    setState(() {
      _error = null;
      _busy = true;
    });
    try {
      await action();
    } catch (_) {
      if (mounted) {
        _error = widget.text('Could not load a background image.',
            'Не удалось загрузить изображение фона.');
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = widget.text;
    final background = workspaceBackground;
    return ListenableBuilder(
      listenable: background,
      builder: (context, _) => Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(spacing: 8, runSpacing: 4, children: [
            for (final (source, label) in [
              ('standard', t('Standard', 'Стандартный')),
              ('slate', t('Slate', 'Сланцевый')),
              ('sand', t('Sand', 'Песочный')),
              if (background.imagePath.isNotEmpty)
                ('custom', t('My image', 'Моё изображение')),
            ])
              ChoiceChip(
                label: Text(label),
                selected: source == background.source,
                onSelected: _busy
                    ? null
                    : (_) => _change(() => background.set('source', source)),
              ),
            TextButton(
              onPressed: _busy ? null : () => _change(background.chooseImage),
              child: Text(t('Choose an image', 'Выбрать изображение')),
            ),
            TextButton(
              onPressed: _busy ? null : () => _change(background.clear),
              child: Text(t('Reset', 'Сбросить')),
            ),
          ]),
          if (_error != null) Text(_error!),
          if (background.source != 'standard') ...[
            SizedBox(
              height: 110,
              width: double.infinity,
              child: background.backdrop(context,
                  preview: true,
                  child: Center(child: Text(t('Preview', 'Предпросмотр')))),
            ),
            for (final (key, label, value) in [
              ('darkness', t('Darkness', 'Затемнение'), background.darkness),
              (
                'opacity',
                t('Image opacity', 'Непрозрачность изображения'),
                background.opacity
              ),
            ]) ...[
              Text(label),
              Slider(
                value: value,
                divisions: 20,
                label: '${(value * 100).round()}%',
                onChanged: _busy
                    ? null
                    : (value) => background.set(key, value.toString()),
              ),
            ],
          ],
        ],
      ),
    );
  }
}
