import 'package:flutter/material.dart';
import 'package:flutter_hbb/yesdesk/enterprise/corporate_account.dart';
import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/theme.dart';
import 'package:flutter_hbb/yesdesk/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('corporate sign-in is disabled without Management API',
      (tester) async {
    await tester.pumpWidget(const MaterialApp(
      home: Scaffold(body: CorporateAccount()),
    ));

    expect(find.text('Corporate sign-in is unconfigured.'), findsOneWidget);
    expect(find.widgetWithText(FilledButton, 'Sign in'), findsNothing);
  });

  testWidgets('device password stays out of the Management API credentials',
      (tester) async {
    Map<String, dynamic>? sentCredentials;
    final session = CorporateSession(
      managementUrl: 'https://management.example.test',
      request: (uri, method, bearer, body) async {
        expect(uri.path, '/v2/auth/ad/session');
        expect(method, 'POST');
        expect(bearer, isNull);
        sentCredentials = body;
        return {
          'token': 'access-token',
          'profile': {
            'username': 'i.bogdanov',
            'display_name': 'Илья Богданов',
            'organization': 'YES Desk',
            'role': 'admin',
            'managed_ad': true,
            'ad_mfa': true,
            'expires_at': DateTime.now()
                    .add(const Duration(minutes: 15))
                    .millisecondsSinceEpoch ~/
                1000,
          },
        };
      },
    );
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [YesDeskColors.light]),
      home: Scaffold(
        body: Column(
          children: [
            const YesDeskProtectedCredential(
              label: 'Device password',
              password: '483920',
              showLabel: 'Show device password',
              hideLabel: 'Hide device password',
              copyLabel: 'Copy device password',
              onCopy: null,
            ),
            CorporateAccount(session: session),
          ],
        ),
      ),
    ));

    expect(find.text('483920'), findsNothing);
    final adminPassword = find.widgetWithText(TextField, 'Password');
    expect(tester.widget<TextField>(adminPassword).obscureText, isTrue);
    await tester.enterText(
        find.widgetWithText(TextField, 'Login'), 'i.bogdanov');
    await tester.enterText(adminPassword, 'test-password');
    await tester.enterText(
        find.widgetWithText(TextField, 'TOTP code'), '123456');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pumpAndSettle();

    expect(sentCredentials, {
      'username': 'i.bogdanov',
      'password': 'test-password',
      'code': '123456',
    });
    expect(find.text('Илья Богданов'), findsOneWidget);
    expect(find.text('i.bogdanov'), findsOneWidget);
    expect(find.text('483920'), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
    session.dispose();
  });
}
