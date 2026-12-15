import 'dart:io';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../models/platform_model.dart';
import 'theme.dart';

final workspaceBackground = WorkspaceBackground();

class WorkspaceBackground extends ChangeNotifier {
  static const _prefix = 'yesdesk-background-';
  static const _limit = 20 * 1024 * 1024;
  static const _sources = ['standard', 'yes', 'custom'];
  static const _fits = {
    'contain': BoxFit.contain,
    'cover': BoxFit.cover,
    'center': BoxFit.none
  };

  String _key(String key, [Brightness? brightness]) =>
      '$_prefix${brightness == null ? '' : '${brightness.name}-'}$key';

  String source(Brightness brightness) {
    final preference = bind.mainGetLocalOption(key: _key('source', brightness));
    final value = preference.isEmpty
        ? bind.mainGetLocalOption(key: _key('source'))
        : preference;
    return _sources.contains(value) ? value : 'standard';
  }

  double intensity(Brightness brightness) =>
      _number('intensity', brightness, .15, 1);
  double panelOpacity(Brightness brightness) =>
      _number('panel', brightness, .95, 1);
  double blur(Brightness brightness) => _number('blur', brightness, 4, 20);

  String fit(Brightness brightness) {
    final value = bind.mainGetLocalOption(key: _key('fit', brightness));
    return _fits.containsKey(value) ? value : 'cover';
  }

  String get imagePath => bind.mainGetLocalOption(key: _key('path'));

  double _number(
      String key, Brightness brightness, double fallback, double maximum) {
    final value =
        double.tryParse(bind.mainGetLocalOption(key: _key(key, brightness)));
    return value != null && value.isFinite
        ? value.clamp(0, maximum).toDouble()
        : fallback;
  }

  Future<void> set(String key, String value, [Brightness? brightness]) async {
    await bind.mainSetLocalOption(key: _key(key, brightness), value: value);
    notifyListeners();
  }

  Future<void> chooseImage(Brightness brightness) async {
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
    await set('source', 'custom', brightness);
    await _removeOwnedImage(old, directory.path);
  }

  Future<void> clear() async {
    final old = imagePath;
    await bind.mainSetLocalOption(key: _key('source'), value: '');
    await bind.mainSetLocalOption(key: _key('path'), value: '');
    for (final brightness in Brightness.values) {
      for (final key in ['source', 'intensity', 'panel', 'blur', 'fit']) {
        await bind.mainSetLocalOption(key: _key(key, brightness), value: '');
      }
    }
    notifyListeners();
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
      {Brightness? brightness, required Widget child}) {
    return ListenableBuilder(
      listenable: this,
      child: child,
      builder: (context, content) {
        final base = Theme.of(context);
        final appearance = brightness ?? base.brightness;
        final theme = appearance == base.brightness
            ? base
            : YesDeskTheme.apply(ThemeData(brightness: appearance));
        final surface = theme.colorScheme.surface;
        final selection = source(appearance);
        final path = imagePath;
        if (selection == 'standard') return Theme(data: theme, child: content!);
        final image = selection == 'custom' && path.isNotEmpty
            ? Image.file(File(path),
                fit: _fits[fit(appearance)],
                excludeFromSemantics: true,
                errorBuilder: (_, __, ___) => ColoredBox(color: surface))
            : Center(
                child: FittedBox(
                  fit: BoxFit.scaleDown,
                  child: Text(
                    'YES',
                    style: TextStyle(
                      color: theme.colorScheme.onSurface,
                      fontWeight: FontWeight.w900,
                      fontSize: 220,
                      letterSpacing: 12,
                    ),
                    semanticsLabel: '',
                  ),
                ),
              );
        final sigma = blur(appearance);
        final opacity = panelOpacity(appearance);
        final panelTheme = theme.copyWith(
          scaffoldBackgroundColor: surface.withOpacity(opacity),
          canvasColor: theme.canvasColor.withOpacity(opacity),
          cardColor: theme.cardColor.withOpacity(opacity),
          cardTheme: theme.cardTheme.copyWith(
            color:
                (theme.cardTheme.color ?? theme.cardColor).withOpacity(opacity),
          ),
        );
        return Stack(fit: StackFit.expand, children: [
          ColoredBox(color: surface),
          ExcludeSemantics(
            child: Opacity(
              opacity: intensity(appearance),
              child: ClipRect(
                  child: sigma == 0
                      ? image
                      : ImageFiltered(
                          imageFilter:
                              ui.ImageFilter.blur(sigmaX: sigma, sigmaY: sigma),
                          child: image,
                        )),
            ),
          ),
          Theme(data: panelTheme, child: content!),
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
  Brightness? _selectedTheme;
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
    final brightness = _selectedTheme ?? Theme.of(context).brightness;
    return ListenableBuilder(
      listenable: background,
      builder: (context, _) => Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SegmentedButton<Brightness>(
            segments: [
              ButtonSegment(
                  value: Brightness.light, label: Text(t('Light', 'Светлая'))),
              ButtonSegment(
                  value: Brightness.dark, label: Text(t('Dark', 'Тёмная'))),
            ],
            selected: {brightness},
            onSelectionChanged: _busy
                ? null
                : (value) => setState(() => _selectedTheme = value.single),
          ),
          const SizedBox(height: 8),
          Wrap(spacing: 8, runSpacing: 4, children: [
            for (final (source, label) in [
              ('standard', t('Standard', 'Стандартный')),
              ('yes', t('Corporate YES', 'Корпоративный YES')),
              if (background.imagePath.isNotEmpty)
                ('custom', t('My image', 'Моё изображение')),
            ])
              ChoiceChip(
                label: Text(label),
                selected: source == background.source(brightness),
                onSelected: _busy
                    ? null
                    : (_) => _change(
                        () => background.set('source', source, brightness)),
              ),
            TextButton(
              onPressed: _busy
                  ? null
                  : () => _change(() => background.chooseImage(brightness)),
              child: Text(t('Choose an image', 'Выбрать изображение')),
            ),
            TextButton(
              onPressed: _busy ? null : () => _change(background.clear),
              child: Text(t('Reset', 'Сбросить')),
            ),
          ]),
          if (_error != null) Text(_error!),
          if (background.source(brightness) != 'standard') ...[
            SizedBox(
              height: 128,
              width: double.infinity,
              child: background.backdrop(
                context,
                brightness: brightness,
                child: Center(
                  child: Card(
                    child: Padding(
                      padding: const EdgeInsets.all(12),
                      child: Wrap(
                        spacing: 12,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          Text(t('Preview', 'Предпросмотр')),
                          FilledButton(
                              onPressed: null,
                              child: Text(t('Connect', 'Подключить'))),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
            if (background.source(brightness) == 'custom')
              DropdownButton<String>(
                value: background.fit(brightness),
                onChanged: _busy
                    ? null
                    : (value) {
                        if (value != null)
                          background.set('fit', value, brightness);
                      },
                items: [
                  DropdownMenuItem(
                      value: 'contain', child: Text(t('Fit', 'Вписать'))),
                  DropdownMenuItem(
                      value: 'cover', child: Text(t('Fill', 'Заполнить'))),
                  DropdownMenuItem(
                      value: 'center', child: Text(t('Center', 'По центру'))),
                ],
              ),
            for (final (key, label, value, max) in [
              (
                'intensity',
                t('Image intensity', 'Интенсивность изображения'),
                background.intensity(brightness),
                1.0
              ),
              (
                'panel',
                t('Panel opacity', 'Непрозрачность панелей'),
                background.panelOpacity(brightness),
                1.0
              ),
              (
                'blur',
                t('Blur', 'Размытие'),
                background.blur(brightness),
                20.0
              ),
            ]) ...[
              Text(label),
              Slider(
                value: value,
                max: max,
                divisions: 20,
                label: key == 'blur'
                    ? '${value.round()} px'
                    : '${(value * 100).round()}%',
                onChanged: _busy
                    ? null
                    : (value) =>
                        background.set(key, value.toString(), brightness),
              ),
            ],
          ],
        ],
      ),
    );
  }
}
