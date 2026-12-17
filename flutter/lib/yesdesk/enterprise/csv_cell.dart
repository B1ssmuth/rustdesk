// Neutralize spreadsheet formulas even when preceded by whitespace.
final _formula = RegExp(r'^\s*[=+\-@]|^[\t\r\n]');

String csvCell(Object? value) {
  final text = value?.toString() ?? '';
  final safe = _formula.hasMatch(text) ? "'$text" : text;
  return '"${safe.replaceAll('"', '""')}"';
}
