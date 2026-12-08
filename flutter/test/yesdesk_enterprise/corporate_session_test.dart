import 'dart:async';
import 'dart:io';

import 'package:flutter_hbb/yesdesk/enterprise/corporate_session.dart';
import 'package:flutter_hbb/yesdesk/storage/windows_credentials.dart';
import 'package:flutter_test/flutter_test.dart';

class MemoryVault implements CredentialStore {
  final entries = <String, String>{};

  @override
  bool get canPersist => true;

  @override
  String? read(String reference) => entries[reference];

  @override
  bool write(String reference, String value) {
    entries[reference] = value;
    return true;
  }

  @override
  bool delete(String reference) {
    entries.remove(reference);
    return true;
  }
}

Map<String, dynamic> session(String access, {int accessSeconds = 300}) {
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  return {
    'token': access,
    'profile': <String, dynamic>{
      'username': 'operator',
      'role': 'admin',
      'managed_ad': true,
      'ad_mfa': true,
      'expires_at': now + accessSeconds,
      'session_expires_at': now + 43200,
    }
  };
}

void main() {
  const management = 'https://management.example.test/pilot';
  late MemoryVault vault;

  setUp(() => vault = MemoryVault());

  CorporateSession client(CorporateRequest request, {String url = management}) {
    final client =
        CorporateSession(managementUrl: url, vault: vault, request: request);
    addTearDown(client.dispose);
    return client;
  }

  test('persists only the refresh token and restores it for the same API',
      () async {
    final signedIn = client((uri, method, bearer, body) async {
      expect(uri.path, '/pilot/v2/auth/ad/session');
      expect(method, 'POST');
      expect(bearer, isNull);
      expect(body,
          {'username': 'operator', 'password': 'secret', 'code': '123456'});
      return {...session('first-access'), 'refresh_token': 'refresh'};
    });
    await signedIn.signIn(' Operator ', 'secret', '123456');
    expect(signedIn.isAdmin, isTrue);
    expect(vault.entries.values.single, 'refresh');

    final otherApi = client((_, __, ___, ____) async {
      fail('An unrelated API should never receive a saved credential');
    }, url: 'https://management.example.test/another');
    await otherApi.restore();
    expect(otherApi.profile, isNull);

    final restarted = client((uri, method, bearer, body) async {
      expect(uri.path, '/pilot/v2/auth/refresh');
      expect(method, 'POST');
      expect(bearer, 'refresh');
      expect(body, isNull);
      return session('new-access');
    });
    await restarted.restore();
    expect(restarted.isAdmin, isTrue);
    expect(restarted.connectionCredentials.token, 'new-access');
  });

  test('temporary outage preserves the credential, server revocation clears it',
      () async {
    vault.write('Session $management', 'refresh');
    final offline = client((_, __, ___, ____) async {
      throw const SocketException('offline');
    });
    await offline.restore();
    expect(offline.profile, isNull);
    expect(vault.entries.values.single, 'refresh');

    final revoked = client((_, __, ___, ____) async {
      throw const CorporateApiError(401);
    });
    await revoked.restore();
    expect(revoked.profile, isNull);
    expect(vault.entries, isEmpty);
  });

  test('concurrent renewals share a request and logout wins over its reply',
      () async {
    final reply = Completer<Map<String, dynamic>>();
    var renewals = 0;
    final signedIn = client((uri, _, bearer, __) async {
      switch (uri.path) {
        case '/pilot/v2/auth/ad/session':
          return {
            ...session('old-access', accessSeconds: 30),
            'refresh_token': 'refresh',
          };
        case '/pilot/v2/auth/refresh':
          expect(bearer, 'refresh');
          renewals++;
          return reply.future;
        case '/pilot/v2/auth/logout':
          expect(bearer, 'refresh');
          expect(vault.entries, isEmpty);
          return {'status': 'ok'};
        default:
          fail('No management request should be sent after logout');
      }
    });

    await signedIn.signIn('operator', 'secret', '123456');
    final first = expectLater(signedIn.api('/v2/accounts'), throwsStateError);
    final second = expectLater(signedIn.api('/v2/accounts'), throwsStateError);
    await signedIn.signOut();
    reply.complete(session('late-access'));
    await Future.wait([first, second]);
    expect(renewals, 1);
    expect(signedIn.profile, isNull);
    expect(vault.entries, isEmpty);
  });

  test('AD sign-in requires the AD route and exposes the server MFA marker',
      () async {
    final domain = client((uri, method, bearer, body) async {
      expect(uri.path, '/pilot/v2/auth/ad/session');
      expect(method, 'POST');
      final result = session('domain-access');
      (result['profile'] as Map)['ad_mfa'] = true;
      return result;
    });
    await domain.signIn('operator', 'domain password', '123456');
    expect(domain.hasAdMfa, isTrue);

    final older = client((uri, _, __, ___) async {
      expect(uri.path, '/pilot/v2/auth/ad/session');
      throw const CorporateApiError(404);
    });
    await expectLater(
      older.signIn('operator', 'domain password', '123456'),
      throwsA(isA<CorporateApiError>()),
    );
  });

  test('a renewed session can lose directory access and retain approval',
      () async {
    final domain = client((uri, _, bearer, __) async {
      switch (uri.path) {
        case '/pilot/v2/auth/ad/session':
          final result = session('initial-access', accessSeconds: 30);
          (result['profile'] as Map)['permissions'] = [
            'deployment',
            'workstations'
          ];
          return {...result, 'refresh_token': 'refresh'};
        case '/pilot/v2/auth/refresh':
          expect(bearer, 'refresh');
          final result = session('renewed-access');
          final profile = result['profile'] as Map<String, dynamic>;
          profile['role'] = 'user';
          profile['permissions'] = ['audit', 'package_approval'];
          return result;
        case '/pilot/v2/software/settings':
          expect(bearer, 'renewed-access');
          return {
            'permissions': ['approve']
          };
        default:
          fail('Unexpected path: ${uri.path}');
      }
    });
    await domain.signIn('operator', 'domain password', '123456');
    expect(domain.canReadDirectory, isTrue);
    expect(domain.canManageSoftware, isTrue);
    expect(domain.canApprovePackages, isFalse);
    await domain.api('/v2/software/settings');
    expect(domain.canReadDirectory, isFalse);
    expect(domain.canManageSoftware, isFalse);
    expect(domain.canApprovePackages, isTrue);
    expect(domain.canReadAudit, isTrue);
    expect(domain.hasAdMfa, isTrue);
  });

  test('AD authenticator setup grants a session only after confirmation',
      () async {
    var attempts = 0;
    final domain = client((uri, method, bearer, body) async {
      expect(uri.path, '/pilot/v2/auth/ad/session');
      expect(method, 'POST');
      expect(bearer, isNull);
      if (++attempts == 1) {
        expect(body, {'username': 'fixture@mcm.ru', 'password': 'secret'});
        return {'totp_setup': 'setup-challenge', 'totp_secret': 'BASE32'};
      }
      expect(body, {
        'username': 'fixture@mcm.ru',
        'password': 'secret',
        'setup': 'setup-challenge',
        'code': '123456',
      });
      return session('access')..['refresh_token'] = 'refresh';
    });
    final setup = await domain.signIn('fixture@mcm.ru', 'secret', '');
    expect(setup?.secret, 'BASE32');
    expect(domain.profile, isNull);
    expect(vault.entries, isEmpty);
    await domain.signIn('fixture@mcm.ru', 'secret', '123456',
        totpSetup: setup!.challenge);
    expect(domain.profile, isNotNull);
    expect(vault.entries.values, ['refresh']);
  });

  test('a previously saved local session is discarded', () async {
    vault.write('Session $management', 'refresh');
    final restored = client((uri, _, __, ___) async {
      expect(uri.path, '/pilot/v2/auth/refresh');
      final result = session('legacy');
      (result['profile'] as Map).remove('managed_ad');
      return result;
    });

    await restored.restore();
    expect(restored.profile, isNull);
    expect(vault.entries, isEmpty);
  });
}
