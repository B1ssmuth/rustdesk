import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/enterprise/windows_admin.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  String russian(String _, String text) => text;

  test('WinRM failures are localized and raw diagnostics are discarded', () {
    expect(
        windowsAdminError(
            const WindowsAdminFailure('windows_identity'), russian),
        contains('другим SID'));
    expect(windowsAdminError(const CorporateApiError(503), russian),
        contains('полномочия в AD'));
    expect(windowsAdminError(const FormatException('#< CLIXML'), russian),
        'Не удалось выполнить операцию.');
    expect(windowsAdminError(const WindowsAdminFailure('cancelled'), russian),
        isNull);
  });
}
