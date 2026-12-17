import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:ffi/ffi.dart';
import 'package:flutter/foundation.dart';
import 'package:win32/win32.dart';

import '../storage/windows_credentials.dart';

final corporateSession = CorporateSession();

String _defaultManagementUrl() {
  const buildUrl = String.fromEnvironment('YESDESK_MANAGEMENT_URL');
  if (kIsWeb || !Platform.isWindows) return buildUrl;
  return using((arena) {
    final path = r'SOFTWARE\YES Apart\YES Desk\Enterprise'
        .toNativeUtf16(allocator: arena);
    final name = 'ManagementUrl'.toNativeUtf16(allocator: arena);
    final buffer = arena<Uint16>(2048);
    final bytes = arena<Uint32>()..value = 2048 * sizeOf<Uint16>();
    final result = RegGetValue(
        HKEY_LOCAL_MACHINE,
        path,
        name,
        REG_ROUTINE_FLAGS.RRF_RT_REG_SZ |
            REG_ROUTINE_FLAGS.RRF_SUBKEY_WOW6464KEY,
        nullptr,
        buffer,
        bytes);
    if (result == WIN32_ERROR.ERROR_FILE_NOT_FOUND ||
        result == WIN32_ERROR.ERROR_PATH_NOT_FOUND) return buildUrl;
    if (result != WIN32_ERROR.ERROR_SUCCESS) return '';
    return buffer.cast<Utf16>().toDartString();
  });
}

typedef CorporateRequest = Future<dynamic> Function(
    Uri uri, String method, String? bearer, Map<String, dynamic>? body);

class CorporateSession extends ChangeNotifier {
  CorporateSession({
    String? managementUrl,
    CredentialStore vault = const WindowsCredentialStore('Enterprise'),
    CorporateRequest? request,
  })  : _base = Uri.tryParse(managementUrl ?? _defaultManagementUrl()),
        _vault = vault,
        _transport = request ?? _sendRequest;

  final Uri? _base;
  final CredentialStore _vault;
  final CorporateRequest _transport;
  String? _token;
  String? _refreshToken;
  DateTime? _accessExpiry;
  DateTime? _sessionExpiry;
  Timer? _revalidate;
  Timer? _expiry;
  Future<void>? _refreshFlight;
  Map<String, dynamic>? _profile;
  bool signingIn = false;
  var _generation = 0;

  bool _persistenceFailed = false;

  Map<String, dynamic>? get profile => _validAccess == null ? null : _profile;
  bool get persistenceFailed => _persistenceFailed;
  bool get configured {
    final uri = _base;
    return !kIsWeb &&
        uri != null &&
        uri.scheme == 'https' &&
        uri.host.isNotEmpty &&
        uri.userInfo.isEmpty &&
        !uri.hasQuery &&
        !uri.hasFragment;
  }

  String get _vaultKey => 'Session ${_base!}';
  bool hasPermission(String permission) {
    final current = profile;
    final permissions = current?['permissions'];
    if (permissions is List) return permissions.contains(permission);
    return permission == 'workstations' && current?['role'] == 'admin';
  }

  bool get isAdmin => hasPermission('workstations');
  bool get canReadDirectory => isAdmin;
  // Personal peer mode remains available outside a corporate session.
  bool get canOpenPeers => profile == null || canReadDirectory;
  bool get hasAdMfa => profile?['ad_mfa'] == true;
  bool get canReadAudit => hasPermission('audit');
  bool get canManageSoftware => hasPermission('deployment');
  bool get canUseSoftware => canManageSoftware;
  bool get canUseServers => hasPermission('servers');

  Future<bool> authorizeServer(String protocol) async {
    if (!canUseServers) return false;
    try {
      final result =
          await api('/v2/servers/authorize/$protocol', method: 'POST');
      return canUseServers && result is Map && result['authorized'] == true;
    } catch (_) {
      return false;
    }
  }

  Object get softwarePermissions => canUseSoftware;

  String? get _validAccess {
    if (_accessExpiry?.isAfter(DateTime.now()) != true) return null;
    return _token;
  }

  ({String operator, String token, String managementUrl})
      get connectionCredentials {
    final token = _validAccess;
    final operator = _profile?['username'];
    if (!canReadDirectory ||
        !configured ||
        token == null ||
        operator is! String) {
      throw StateError('Corporate sign-in required');
    }
    return (operator: operator, token: token, managementUrl: _base.toString());
  }

  Future<void> restore() async {
    if (!configured ||
        !_vault.canPersist ||
        signingIn ||
        _refreshToken != null) {
      return;
    }
    try {
      _refreshToken = _vault.read(_vaultKey);
    } on FormatException {
      _vault.delete(_vaultKey);
      return;
    }
    if (_refreshToken == null) return;
    signingIn = true;
    _startRevalidation();
    notifyListeners();
    try {
      await _renew();
    } finally {
      signingIn = false;
      notifyListeners();
    }
  }

  Future<({String challenge, String secret})?> signIn(
      String username, String password, String code,
      {String? totpSetup}) async {
    if (!configured || signingIn || _validAccess != null) return null;
    signingIn = true;
    notifyListeners();
    try {
      if (_refreshToken != null) await signOut();
      final credentials = <String, dynamic>{
        'username': username.trim().toLowerCase(),
        'password': password,
        if (code.isNotEmpty) 'code': code.trim(),
        if (totpSetup != null) 'setup': totpSetup,
      };
      final result = await _request('/v2/auth/ad/session',
          method: 'POST', body: credentials) as Map<String, dynamic>;
      if (result['totp_setup'] is String && result['totp_secret'] is String) {
        return (
          challenge: result['totp_setup'] as String,
          secret: result['totp_secret'] as String,
        );
      }
      _refreshToken = result['refresh_token'] as String?;
      final refresh = _refreshToken;
      _applySession(result);
      if (refresh != null && _vault.canPersist) {
        _persistenceFailed = !_vault.write(_vaultKey, refresh);
      }
      _startRevalidation();
      return null;
    } catch (_) {
      _clear();
      rethrow;
    } finally {
      signingIn = false;
      notifyListeners();
    }
  }

  DateTime _deadline(int seconds) =>
      DateTime.fromMillisecondsSinceEpoch(seconds * 1000);

  void _applySession(Map<String, dynamic> result) {
    final profile = result['profile'] as Map<String, dynamic>;
    if (!_isManagedSession(profile)) throw const CorporateApiError(401);
    _token = result['token'] as String;
    _setProfile(profile);
  }

  bool _isManagedSession(Map<String, dynamic> profile) =>
      profile['ad_mfa'] == true &&
      profile['managed_ad'] == true &&
      (profile['permissions'] is List
          ? (profile['permissions'] as List)
              .any(const {'workstations', 'deployment', 'servers'}.contains)
          : profile['role'] == 'admin');

  void _setProfile(Map<String, dynamic> profile) {
    if (!_isManagedSession(profile)) throw const CorporateApiError(401);
    final accessExpiry = _deadline(profile['expires_at'] as int);
    final sessionExpiry = _deadline(
        (profile['session_expires_at'] ?? profile['expires_at']) as int);
    final now = DateTime.now();
    if (!accessExpiry.isAfter(now) || !sessionExpiry.isAfter(now)) {
      throw StateError('Session expired');
    }
    _accessExpiry = accessExpiry;
    _sessionExpiry = sessionExpiry;
    _expiry?.cancel();
    _expiry = Timer(accessExpiry.difference(now), () {
      if (_sessionExpiry?.isAfter(DateTime.now()) != true ||
          _refreshToken == null) {
        _endSession();
      } else {
        _hideProfile();
        unawaited(_renew());
      }
    });
    final permissions = profile['permissions'];
    final previous = _profile?['permissions'];
    if (permissions is List) {
      profile = {
        ...profile,
        'permissions': previous is List && listEquals(previous, permissions)
            ? previous
            : List.unmodifiable(permissions),
      };
    }
    if (!mapEquals(_profile, profile)) {
      _profile = Map.unmodifiable(profile);
      notifyListeners();
    }
  }

  void _startRevalidation() {
    _revalidate?.cancel();
    _revalidate = Timer.periodic(const Duration(seconds: 25), (_) {
      unawaited(_checkSession());
    });
  }

  bool get _needsRenewal =>
      _accessExpiry?.isAfter(DateTime.now().add(const Duration(minutes: 1))) !=
      true;

  Future<void> _checkSession() async {
    if (_sessionExpiry?.isAfter(DateTime.now()) == false) {
      _endSession();
      return;
    }
    final token = _validAccess;
    if (_refreshToken != null && _needsRenewal) {
      await _renew();
    } else if (token != null) {
      final generation = _generation;
      try {
        final profile = await _request('/v2/auth/me', bearer: token)
            as Map<String, dynamic>;
        if (generation == _generation && token == _token) _setProfile(profile);
      } on CorporateApiError catch (error) {
        if (generation != _generation || token != _token) return;
        if (error.statusCode == 503) {
          _hideProfile();
          return;
        }
        if (error.statusCode != 401) return;
        if (_refreshToken == null) {
          _endSession();
        } else {
          _hideProfile();
          await _renew();
        }
      } catch (_) {
        // Existing authorization expires on its own during a network outage.
      }
    }
  }

  Future<void> _renew() {
    final token = _refreshToken;
    if (token == null) return Future.value();
    return _refreshFlight ??= _refreshAccess(token, _generation);
  }

  Future<void> _refreshAccess(String token, int generation) async {
    try {
      final result =
          await _request('/v2/auth/refresh', method: 'POST', bearer: token)
              as Map<String, dynamic>;
      if (generation == _generation) _applySession(result);
    } on CorporateApiError catch (error) {
      if (generation != _generation) return;
      if (error.statusCode == 401 || error.statusCode == 404) {
        _endSession();
      } else if (error.statusCode == 503) {
        _hideProfile();
      }
    } catch (_) {
      // A temporarily unreachable API must not erase the saved refresh token.
    } finally {
      if (generation == _generation) _refreshFlight = null;
    }
  }

  void _hideProfile() {
    _token = null;
    _accessExpiry = null;
    if (_profile == null) return;
    _profile = null;
    notifyListeners();
  }

  void _clear() {
    _generation++;
    _refreshToken = null;
    _persistenceFailed = false;
    _sessionExpiry = null;
    _refreshFlight = null;
    _expiry?.cancel();
    _revalidate?.cancel();
    _hideProfile();
  }

  void _endSession() {
    if (_refreshToken != null && _vault.canPersist) _vault.delete(_vaultKey);
    _clear();
  }

  Future<void> signOut() async {
    final refresh = _refreshToken;
    final token = refresh ?? _token;
    _clear();
    final cleared =
        refresh == null || !_vault.canPersist || _vault.delete(_vaultKey);
    if (token != null) {
      await _request('/v2/auth/logout', method: 'POST', bearer: token);
    }
    if (!cleared) throw StateError('Could not clear stored session');
  }

  @override
  void dispose() {
    _generation++;
    _expiry?.cancel();
    _revalidate?.cancel();
    super.dispose();
  }

  Future<dynamic> api(String path,
      {Map<String, String>? query,
      String method = 'GET',
      Map<String, dynamic>? body}) async {
    final generation = _generation;
    if (_refreshToken != null && _needsRenewal) await _renew();
    final token = _validAccess;
    if (token == null || generation != _generation) {
      throw StateError('Corporate sign-in required');
    }
    final result = await _request(path,
        bearer: token, query: query, method: method, body: body);
    if (generation != _generation) throw StateError('Corporate session ended');
    return result;
  }

  Future<Map> uploadInstaller(String path, File file, Map<String, String> query,
      {void Function(double)? onProgress, Future<void>? cancelled}) async {
    final generation = _generation;
    if (_refreshToken != null && _needsRenewal) await _renew();
    final token = _validAccess;
    if (token == null || generation != _generation) {
      throw StateError('Corporate sign-in required');
    }
    final length = await file.length();
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 10);
    var aborted = false;
    cancelled?.then((_) {
      aborted = true;
      client.close(force: true);
    });
    try {
      final url = _uri(path, query);
      if (url.scheme != 'https') throw StateError('HTTPS required');
      final request = await client.postUrl(url);
      request.followRedirects = false;
      request.headers.set('Authorization', 'Bearer $token');
      request.headers.contentType = ContentType.binary;
      request.contentLength = length;
      var sent = 0;
      var lastPercent = -1;
      await request.addStream(
          file.openRead().timeout(const Duration(minutes: 2)).map((bytes) {
        if (aborted || generation != _generation)
          throw StateError('Upload cancelled');
        sent += bytes.length;
        final percent = sent * 100 ~/ length;
        if (percent != lastPercent) {
          lastPercent = percent;
          onProgress?.call(sent / length);
        }
        return bytes;
      }));
      final response =
          await request.close().timeout(const Duration(minutes: 3));
      if (response.statusCode != 201) {
        throw CorporateApiError(
            response.statusCode, await _softwareDetail(response));
      }
      final result = jsonDecode(await response
          .transform(utf8.decoder)
          .join()
          .timeout(const Duration(seconds: 10)));
      if (aborted || generation != _generation) {
        throw StateError('Corporate session ended');
      }
      return result as Map;
    } finally {
      client.close(force: true);
    }
  }

  Future<void> downloadWorkstationFile(String path, File destination,
      {required Future<void> cancelled,
      required int maxBytes,
      required void Function(double, int) onProgress,
      bool replace = true}) async {
    final generation = _generation;
    if (_refreshToken != null && _needsRenewal) await _renew();
    final token = _validAccess;
    if (token == null || generation != _generation) {
      throw StateError('Corporate sign-in required');
    }
    final url = _uri(path, null);
    if (url.scheme != 'https') throw StateError('HTTPS required');
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 10);
    final folder = await destination.parent.createTemp('.yesdesk-');
    final temporary = File('${folder.path}${Platform.pathSeparator}download');
    var aborted = false;
    cancelled.then((_) {
      aborted = true;
      client.close(force: true);
    });
    try {
      final request = await client.getUrl(url);
      request.followRedirects = false;
      request.headers.set('Authorization', 'Bearer $token');
      final response =
          await request.close().timeout(const Duration(seconds: 20));
      if (response.statusCode != 200)
        throw CorporateApiError(response.statusCode);
      final size = response.contentLength;
      final expected = response.headers.value('X-Yesdesk-File-SHA256');
      if (size < 0 || size > maxBytes || expected == null) {
        throw const FormatException('Invalid transfer');
      }
      final writer = await temporary.open(mode: FileMode.writeOnly);
      var received = 0;
      try {
        final digest = await sha256
            .bind(
              response
                  .timeout(const Duration(seconds: 10))
                  .asyncMap((bytes) async {
                received += bytes.length;
                if (aborted || generation != _generation || received > size) {
                  throw const FormatException('Interrupted transfer');
                }
                await writer.writeFrom(bytes);
                onProgress(size == 0 ? 1 : received / size, received);
                return bytes;
              }),
            )
            .first;
        if (received != size || digest.toString() != expected) {
          throw const FormatException('Invalid transfer');
        }
      } finally {
        await writer.close();
      }
      if (aborted || generation != _generation)
        throw StateError('Transfer cancelled');
      final current =
          await FileSystemEntity.type(destination.path, followLinks: false);
      if (current != FileSystemEntityType.notFound &&
          (!replace || current != FileSystemEntityType.file)) {
        throw const FileSystemException('Destination is already in use');
      }
      await temporary.rename(destination.path);
    } finally {
      client.close(force: true);
      try {
        await folder.delete(recursive: true);
      } on FileSystemException {
        // A temporary artifact may be held open by local security software.
      }
    }
  }

  Uri _uri(String path, Map<String, String>? query) {
    final base = _base!;
    final prefix = base.path.endsWith('/')
        ? base.path.substring(0, base.path.length - 1)
        : base.path;
    return base.replace(path: '$prefix$path', queryParameters: query);
  }

  Future<dynamic> _request(String path,
      {String? bearer,
      Map<String, String>? query,
      String method = 'GET',
      Map<String, dynamic>? body}) async {
    return _transport(_uri(path, query), method, bearer, body);
  }

  static Future<String?> _softwareDetail(HttpClientResponse response) async {
    final bytes = BytesBuilder();
    try {
      await for (final chunk in response.timeout(const Duration(seconds: 5))) {
        if (bytes.length + chunk.length > 4096) return null;
        bytes.add(chunk);
      }
      final message = jsonDecode(utf8.decode(bytes.takeBytes()));
      return message is Map && message['detail'] is String
          ? message['detail'] as String
          : null;
    } catch (_) {
      return null;
    }
  }

  static Future<dynamic> _sendRequest(Uri uri, String method, String? bearer,
      Map<String, dynamic>? body) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 10);
    try {
      final request = await client.openUrl(method, uri);
      request.followRedirects = false;
      if (bearer != null)
        request.headers.set('Authorization', 'Bearer $bearer');
      if (body != null) {
        request.headers.contentType = ContentType.json;
        request.write(jsonEncode(body));
      }
      final response =
          await request.close().timeout(const Duration(seconds: 10));
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw CorporateApiError(
            response.statusCode,
            uri.path.contains('/v2/software/')
                ? await _softwareDetail(response)
                : null);
      }
      final result = BytesBuilder();
      await for (final chunk in response.timeout(const Duration(seconds: 10))) {
        if (result.length + chunk.length > 2 * 1024 * 1024) {
          throw StateError('Corporate response too large');
        }
        result.add(chunk);
      }
      return result.isEmpty
          ? null
          : jsonDecode(utf8.decode(result.takeBytes()));
    } finally {
      client.close(force: true);
    }
  }
}

class CorporateApiError implements Exception {
  const CorporateApiError(this.statusCode, [this.detail]);
  final int statusCode;
  final String? detail;
}
