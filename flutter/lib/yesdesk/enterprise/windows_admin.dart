import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:path/path.dart' as p;

import 'managed_workspace.dart' show WorkspaceApi;

/// Runs bundled operations using the operator's Windows identity and WinRM.
class WindowsAdmin {
  const WindowsAdmin(this.computerId, this.request);

  final String computerId;
  final WorkspaceApi request;

  Future<Map<String, dynamic>> run(String operation, String asset,
      [Map<String, dynamic> arguments = const {}]) async {
    final systemRoot = Platform.environment['SystemRoot'];
    if (!Platform.isWindows || systemRoot == null) {
      throw UnsupportedError('Windows administration requires Windows.');
    }
    final auth = await request(
        '/v2/workspace/ad/$computerId/windows/$operation',
        method: 'POST',
        query: {
          if (operation == 'process_stop') 'pid': arguments['pid'].toString(),
          if (arguments['service'] case final String service)
            'service': service,
          if (arguments['mode'] case final String mode) 'mode': mode,
        }) as Map;
    final receipt = auth['receipt'] as int?;
    Map<String, dynamic> response;
    try {
      response = await _run(systemRoot, auth, operation, asset, arguments);
    } catch (_) {
      if (receipt != null) await _report(receipt, 'unconfirmed');
      rethrow;
    }
    if (receipt != null) {
      final result = response['stopped'] == true || response['changed'] == true
          ? 'completed'
          : 'unconfirmed';
      response['result_audited'] = await _report(receipt, result);
    }
    return response;
  }

  Future<bool> _report(int receipt, String result) async {
    try {
      await request('/v2/workspace/windows/audit/$receipt',
          method: 'POST', query: {'result': result});
      return true;
    } catch (_) {
      return false;
    }
  }

  Future<Map<String, dynamic>> _run(String systemRoot, Map auth,
      String operation, String asset, Map<String, dynamic> arguments) async {
    final host = _encoded(auth['host'] as String);
    final sid = _encoded(auth['sid'] as String);
    final input = _encoded(jsonEncode({...arguments, 'operation': operation}));
    final script = await rootBundle.loadString('assets/$asset');
    final command = '''
\$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new(\$false)
function Decode([string] \$value) {
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\$value))
}
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne (Decode '$sid')) {
    throw 'Windows sign-in must match the YES Desk operator.'
}
\$options = New-PSSessionOption -OpenTimeout 5000 -OperationTimeout 20000
Invoke-Command -ComputerName (Decode '$host') -Authentication Kerberos -SessionOption \$options -ArgumentList (Decode '$sid'), (Decode '$input') -ScriptBlock {
    param([string] \$operatorSid, [string] \$payload)
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne \$operatorSid) {
        throw 'WinRM must execute as the YES Desk operator.'
    }
    & {
$script
    } \$payload
}
''';
    final executable = p.windows.join(
        systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    final encoded = encodePowerShell(command);
    final process = await Process.start(executable, [
      '-NoLogo',
      '-NoProfile',
      '-NonInteractive',
      '-EncodedCommand',
      encoded,
    ]);
    final output = process.stdout.transform(utf8.decoder).join();
    final errors = process.stderr.transform(utf8.decoder).join();
    final result = await Future.wait<Object>([process.exitCode, output, errors])
        .timeout(const Duration(seconds: 30), onTimeout: () {
      process.kill();
      throw const ProcessException('powershell.exe', [], 'WinRM timed out');
    });
    if (result[0] != 0) {
      throw ProcessException('powershell.exe', [], result[2] as String);
    }
    return {
      ...jsonDecode(result[1] as String) as Map<String, dynamic>,
      if (operation == 'service_list') 'allowed': auth['services'],
    };
  }

  Future<({String host, String sid, String login})> terminalAccess(
      bool cmd) async {
    final auth = await request(
        '/v2/workspace/ad/$computerId/windows/terminal_${cmd ? 'cmd' : 'powershell'}',
        method: 'POST') as Map;
    return (
      host: auth['host'] as String,
      sid: auth['sid'] as String,
      login: auth['login'] as String,
    );
  }

  static String encodePowerShell(String command) => base64Encode([
        for (final unit in command.codeUnits) ...[unit & 0xff, unit >> 8],
      ]);

  static String _encoded(String value) => base64Encode(utf8.encode(value));
}
