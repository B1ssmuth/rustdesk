import 'package:flutter_hbb/yesdesk/enterprise/csv_cell.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('audit and software CSV quote fields and neutralize formulas', () {
    expect(csvCell(null), '""');
    expect(csvCell('Файл "А", Б\nВ'), '"Файл ""А"", Б\nВ"');
    for (final formula in [
      '  =1',
      '+1',
      '-2',
      '@name',
      '\tdata',
      '\rrow',
      '\nrow'
    ]) {
      expect(csvCell(formula), '"\'$formula"');
    }
  });
}
