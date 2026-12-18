import 'package:flutter_hbb/yesdesk/rdp/shadow.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Shadow uses the exact session and Windows consent', () {
    for (final mode in ['control', 'view']) {
      expect(shadowArguments('host-1.mcm.ru', 15, mode), [
        '/v:host-1.mcm.ru',
        '/shadow:15',
        if (mode == 'control') '/control',
      ]);
    }
    for (final bad in [
      'x',
      '127.0.0.1',
      'a.mcm.ru /control',
      'a.mcm.ru.example',
      'a.mcm.ru\n'
    ]) {
      expect(() => shadowArguments(bad, 15, 'view'), throwsFormatException);
    }
    expect(
        () => shadowArguments('host.mcm.ru', 0, 'view'), throwsFormatException);
    expect(() => shadowArguments('host.mcm.ru', 4, 'other'),
        throwsFormatException);
  });
}
