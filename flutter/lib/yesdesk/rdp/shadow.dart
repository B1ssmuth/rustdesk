import 'dart:ffi';
import 'dart:io';
import 'package:ffi/ffi.dart';
import 'package:path/path.dart' as p;
import 'package:win32/win32.dart';

import 'rdp_launcher.dart';

List<String> shadowArguments(String fqdn, int id, String mode) {
  if (!RegExp(r'^[a-z0-9][a-z0-9-]{0,62}\.mcm\.ru$').hasMatch(fqdn) ||
      id < 1 ||
      id > 0x7fffffff ||
      !const {'control', 'view'}.contains(mode)) {
    throw const FormatException('Invalid Shadow target');
  }
  return ['/v:$fqdn', '/shadow:$id', if (mode == 'control') '/control'];
}

typedef _Prompt = Uint32 Function(
    Pointer<Void>,
    Pointer<Utf16>,
    Pointer<Void>,
    Uint32,
    Pointer<Utf16>,
    Uint32,
    Pointer<Utf16>,
    Uint32,
    Pointer<Int32>,
    Uint32);
typedef _Launch = Int32 Function(
    Pointer<Utf16>,
    Pointer<Utf16>,
    Pointer<Utf16>,
    Uint32,
    Pointer<Utf16>,
    Pointer<Utf16>,
    Uint32,
    Pointer<Void>,
    Pointer<Utf16>,
    Pointer<STARTUPINFO>,
    Pointer<PROCESS_INFORMATION>);

/// Windows collects credentials before the final live Agent check. Passwords never
/// enter Dart strings, the process command line, or the Management API.
class ShadowLogin {
  final _secret = calloc<Uint16>(256);
  String? _user;
  String? _domain;
  bool prompt(String login, String fqdn) {
    final ask = DynamicLibrary.open(p.windows
            .join(p.windows.dirname(RdpLauncher.systemMstsc()), 'credui.dll'))
        .lookupFunction<
            _Prompt,
            int Function(
                Pointer<Void>,
                Pointer<Utf16>,
                Pointer<Void>,
                int,
                Pointer<Utf16>,
                int,
                Pointer<Utf16>,
                int,
                Pointer<Int32>,
                int)>('CredUIPromptForCredentialsW');
    return using((arena) {
      final name = arena<Uint16>(514);
      final initial =
          login.contains('\\') || login.contains('@') ? login : '$login@mcm.ru';
      if (initial.length < 514) {
        name.asTypedList(initial.length).setAll(0, initial.codeUnits);
      }
      // GENERIC_CREDENTIALS | ALWAYS_SHOW_UI | DO_NOT_PERSIST
      final code = ask(nullptr, fqdn.toNativeUtf16(allocator: arena), nullptr,
          0, name.cast(), 514, _secret.cast(), 256, arena<Int32>(), 0x40082);
      if (code == 1223) return false;
      if (code != 0) throw OSError('CredUI', code);
      final parts = name.cast<Utf16>().toDartString().split('\\');
      if (parts.length == 2) {
        _domain = parts.first;
      } else if (parts.length != 1 || !parts.last.contains('@')) {
        throw const FormatException('Domain login required');
      }
      _user = parts.last;
      return true;
    });
  }

  ({Future<int> exitCode}) start(String host, int id, String mode) {
    final args = shadowArguments(host, id, mode);
    final exe = RdpLauncher.systemMstsc();
    final create = DynamicLibrary.open('advapi32.dll').lookupFunction<
        _Launch,
        int Function(
            Pointer<Utf16>,
            Pointer<Utf16>,
            Pointer<Utf16>,
            int,
            Pointer<Utf16>,
            Pointer<Utf16>,
            int,
            Pointer<Void>,
            Pointer<Utf16>,
            Pointer<STARTUPINFO>,
            Pointer<PROCESS_INFORMATION>)>('CreateProcessWithLogonW');
    return using((arena) {
      final info = arena<STARTUPINFO>()..ref.cb = sizeOf<STARTUPINFO>();
      final process = arena<PROCESS_INFORMATION>();
      Pointer<Utf16> wide(String s) => s.toNativeUtf16(allocator: arena);
      // LOGON_NETCREDENTIALS_ONLY. Windows performs network authorization at the host.
      final ok = create(
          wide(_user!),
          _domain == null ? nullptr : wide(_domain!),
          _secret.cast(),
          2,
          wide(exe),
          wide('"$exe" ${args.join(' ')}'),
          0,
          nullptr,
          nullptr,
          info,
          process);
      if (ok == 0) throw OSError('mstsc', GetLastError());
      CloseHandle(process.ref.hThread);
      return (exitCode: _wait(process.ref.hProcess),);
    });
  }

  static Future<int> _wait(int handle) async {
    final code = calloc<Uint32>();
    try {
      while (WaitForSingleObject(handle, 0) == 258) {
        await Future<void>.delayed(const Duration(seconds: 1));
      }
      return GetExitCodeProcess(handle, code) == 0 ? -1 : code.value;
    } finally {
      CloseHandle(handle);
      calloc.free(code);
    }
  }

  void dispose() {
    _secret.asTypedList(256).fillRange(0, 256, 0);
    calloc.free(_secret);
  }
}
