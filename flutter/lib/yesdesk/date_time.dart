DateTime? yesDeskLocalTime(Object? value) => switch (value) {
      final DateTime time => time.toLocal(),
      final int epoch =>
        DateTime.fromMillisecondsSinceEpoch(epoch * 1000, isUtc: true)
            .toLocal(),
      final String timestamp => DateTime.tryParse(timestamp)?.toLocal(),
      _ => null,
    };

String formatYesDeskTime(Object? value, {bool seconds = false}) {
  final time = yesDeskLocalTime(value);
  if (time == null) return '—';
  String two(int number) => number.toString().padLeft(2, '0');
  return '${two(time.day)}.${two(time.month)}.${time.year} '
      '${two(time.hour)}:${two(time.minute)}'
      '${seconds ? ':${two(time.second)}' : ''}';
}

String formatYesDeskDuration(Duration duration, {required bool russian}) {
  if (duration.isNegative) return '—';
  final days = duration.inDays;
  final hours = duration.inHours % 24;
  final minutes = duration.inMinutes % 60;
  return [
    if (days > 0) '$days ${russian ? 'д' : 'd'}',
    if (hours > 0) '$hours ${russian ? 'ч' : 'h'}',
    if (minutes > 0) '$minutes ${russian ? 'мин' : 'min'}',
    if (duration.inMinutes == 0) '${duration.inSeconds} ${russian ? 'с' : 's'}',
  ].join(' ');
}
