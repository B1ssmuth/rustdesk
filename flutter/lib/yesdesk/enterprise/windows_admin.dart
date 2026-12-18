import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path/path.dart' as p;

import '../date_time.dart';
import 'corporate_session.dart';
import 'managed_workspace.dart' show WorkspaceApi;

typedef WindowsCredential = ({String login, String password});

/// Runs bundled operations under the operator's identity on the remote host.
class WindowsAdmin {
  const WindowsAdmin(this.computerId, this.request,
      {this.credentialHost,
      this.promptCredential,
      this.deviceId,
      this.native = false});

  final String computerId;
  final WorkspaceApi request;
  final Future<WindowsCredential?> Function()? promptCredential;
  final String? credentialHost;
  final String? deviceId;
  final bool native;

  String get _nativePath => '/v2/devices/$deviceId/native-windows';

  Future<Map> agentStatus() async {
    if (deviceId == null) return {'status': 'uninstalled'};
    try {
      return await request(_nativePath) as Map;
    } on CorporateApiError catch (error) {
      if (error.statusCode == 404) return {'status': 'unsupported'};
      rethrow;
    }
  }

  Future<Map> powerStatus(String jobId) async =>
      await request('$_nativePath/jobs/$jobId') as Map;

  Future<Map> removalRecipes(int offset, {String? fingerprint}) async =>
      await request('/v2/windows-removal-recipes', query: {
        'offset': offset.toString(),
        if (fingerprint != null) 'fingerprint': fingerprint,
      }) as Map;

  Future<void> approveRemovalRecipe(
      String job, String fingerprint, Map<String, dynamic> policy) async {
    await request('$_nativePath/removal-recipes', method: 'POST', body: {
      'candidate_job': job,
      'target': fingerprint,
      ...policy,
      'confirmed': true,
    });
  }

  Future<Map> maintenancePolicies(int offset) async =>
      await request('/v2/windows-maintenance-policies',
          query: {'offset': offset.toString()}) as Map;

  Future<void> approveMaintenancePolicy(Map<String, dynamic> policy) async {
    await request('/v2/windows-maintenance-policies',
        method: 'POST', body: {...policy, 'confirmed': true});
  }

  Future<void> revokeMaintenancePolicy(String id) async {
    await request('/v2/windows-maintenance-policies/$id', method: 'DELETE');
  }

  Future<void> revokeRemovalRecipe(String id) async {
    await request('/v2/windows-removal-recipes/$id', method: 'DELETE');
  }

  Future<Map> softwareHistory(int offset) async =>
      await request('$_nativePath/software-history',
          query: {'offset': offset.toString()}) as Map;

  Future<Map<String, dynamic>> _runNative(
      String operation, Map<String, dynamic> arguments, bool Function()? active,
      {Future<void> Function(String)? prepare,
      Future<void>? cancelled,
      bool maintenance = false,
      void Function()? onAwaitingInventory}) async {
    if (deviceId == null) throw const WindowsAdminFailure('agent_unsupported');
    if (active?.call() == false) throw const WindowsAdminFailure('cancelled');
    final queued = await request('$_nativePath/jobs', method: 'POST', body: {
      'operation': operation,
      'arguments': arguments,
      if (maintenance) 'maintenance': true,
      if (const {'file_list', 'file_change', 'file_transfer'}
          .contains(operation))
        'operator_paths': true,
      'confirmed': const {
            'process_stop',
            'process_restart',
            'process_priority',
            'service_start',
            'service_stop',
            'service_restart',
            'service_pause',
            'service_continue',
            'service_mode',
            'power_restart',
            'power_shutdown',
            'print_cancel',
            'session_notify',
            'session_disconnect',
            'session_logoff',
            'session_lock',
            'software_remove',
            'file_change',
          }.contains(operation) ||
          prepare != null,
    }) as Map;
    final id = queued['id'] as String;
    final path = '$_nativePath/jobs/$id';
    Future<void> cancel() async {
      try {
        await request(path, method: 'DELETE');
      } catch (_) {
        // A write already authorized by the agent cannot be recalled here.
      }
    }

    var waitingForJob = true;
    cancelled?.then((_) async {
      if (waitingForJob) await cancel();
    });
    try {
      if (prepare != null) await prepare(path);
    } catch (_) {
      await cancel();
      rethrow;
    }
    final waiting = Stopwatch()..start();
    var timeout = Duration(
        seconds: switch (operation) {
      'software_remove' => 200,
      'file_transfer' => 125,
      _ => 95,
    });
    var awaitingInventory = false;
    while (waiting.elapsed < timeout) {
      if (active?.call() == false) throw const WindowsAdminFailure('cancelled');
      final status = await request(path) as Map;
      if (onAwaitingInventory != null &&
          operation == 'software_remove' &&
          status['state'] == 'scheduled') {
        if (!awaitingInventory) {
          awaitingInventory = true;
          // Match the server's five-minute window for inventory confirmation.
          timeout = waiting.elapsed + const Duration(minutes: 5, seconds: 5);
          onAwaitingInventory();
        }
        await Future<void>.delayed(const Duration(seconds: 3));
        continue;
      }
      switch (status['state']) {
        case 'completed':
        case 'scheduled':
          final result = status['result'];
          if (result is! Map) {
            throw const WindowsAdminFailure('invalid_response');
          }
          waitingForJob = false;
          return {
            ...Map<String, dynamic>.from(result),
            'result_audited': true,
            if (operation == 'software_remove') 'state': status['state'],
            if (operation == 'diagnostics' ||
                operation == 'power_restart' ||
                operation == 'power_shutdown' ||
                operation == 'file_transfer')
              'job_id': queued['id'],
          };
        case 'failed':
          final result = status['result'];
          if (operation == 'software_remove' &&
              result is Map &&
              result.containsKey('exit_code')) {
            return {...Map<String, dynamic>.from(result), 'state': 'failed'};
          }
          final code = result is Map ? result['code'] : null;
          final windowsError = result is Map ? result['windows_error'] : null;
          throw WindowsAdminFailure(code is String ? code : 'operation_failed',
              windowsError: windowsError is int ? windowsError : null);
        case 'cancelled':
          throw const WindowsAdminFailure('job_revoked');
        case 'expired':
          throw const WindowsAdminFailure('job_expired');
        case 'unconfirmed':
          final result = status['result'];
          if (operation == 'software_remove' &&
              result is Map &&
              result.containsKey('exit_code')) {
            return {
              ...Map<String, dynamic>.from(result),
              'state': 'unconfirmed'
            };
          }
          throw const WindowsAdminFailure('job_unconfirmed');
        case 'queued':
        case 'running':
          await Future<void>.delayed(const Duration(seconds: 1));
        default:
          throw const WindowsAdminFailure('invalid_response');
      }
    }
    if (active?.call() == false) {
      throw const WindowsAdminFailure('cancelled');
    }
    try {
      await request(path, method: 'DELETE');
    } catch (_) {
      // Only a queued job can be cancelled. A running job is never reissued.
    }
    throw const WindowsAdminFailure('job_unconfirmed');
  }

  Future<String> transferPath(Map<String, dynamic> args,
      {required bool Function() active,
      required Future<void> cancelled,
      Future<void> Function(String)? prepare}) async {
    if (!native) throw const WindowsAdminFailure('agent_unsupported');
    final result = await _runNative('file_transfer', args, active,
        prepare: prepare, cancelled: cancelled);
    return '$_nativePath/jobs/${result['job_id']}/download';
  }

  Future<Map<String, dynamic>> read(
      String operation, String asset, bool Function() active,
      [Map<String, dynamic> arguments = const {}]) {
    return native
        ? _runNative(operation, arguments, active)
        : run(operation, asset, arguments);
  }

  Future<Map<String, dynamic>> removeSoftware(
    Map<String, dynamic> arguments, {
    required bool maintenance,
    required bool Function() active,
    required void Function() onAwaitingInventory,
  }) {
    if (!native) throw const WindowsAdminFailure('agent_unsupported');
    return _runNative('software_remove', arguments, active,
        maintenance: maintenance, onAwaitingInventory: onAwaitingInventory);
  }

  Future<Map<String, dynamic>> runMaintenance(
      String operation, Map<String, dynamic> arguments) {
    if (!native) throw const WindowsAdminFailure('agent_unsupported');
    return _runNative(operation, arguments, null, maintenance: true);
  }

  Future<Map<String, dynamic>> run(String operation, String asset,
      [Map<String, dynamic> arguments = const {}]) async {
    if (native) return _runNative(operation, arguments, null);
    final systemRoot = Platform.environment['SystemRoot'];
    if (!Platform.isWindows || systemRoot == null) {
      throw const WindowsAdminFailure('platform');
    }
    final credential = await promptCredential?.call();
    if (promptCredential != null && credential == null) {
      throw const WindowsAdminFailure('cancelled');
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
      if (credential != null &&
          (auth['host'] as String).toLowerCase() !=
              credentialHost?.toLowerCase().replaceFirst(RegExp(r'\.$'), '')) {
        throw const WindowsAdminFailure('host_changed');
      }
      response =
          await _run(systemRoot, auth, operation, asset, arguments, credential);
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

  Future<Map<String, dynamic>> _run(
      String systemRoot,
      Map auth,
      String operation,
      String asset,
      Map<String, dynamic> arguments,
      WindowsCredential? credential) async {
    final host = _encoded(auth['host'] as String);
    final sid = _encoded(auth['sid'] as String);
    final input = _encoded(jsonEncode({...arguments, 'operation': operation}));
    final script = await rootBundle.loadString('assets/$asset');
    final authMode = credential == null ? 'kerberos' : 'https';
    final command = '''
\$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new(\$false)
function Decode([string] \$value) {
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\$value))
}
\$parameters = @{
    ComputerName = (Decode '$host')
    SessionOption = (New-PSSessionOption -OpenTimeout 5000 -OperationTimeout 20000)
    Authentication = 'Kerberos'
}
if ('$authMode' -eq 'https') {
    [Console]::InputEncoding = [Text.UTF8Encoding]::new(\$false)
    \$secret = ConvertFrom-Json -InputObject ([Console]::ReadLine())
    \$password = ConvertTo-SecureString -String \$secret.password -AsPlainText -Force
    \$parameters.Credential = [pscredential]::new(\$secret.login, \$password)
    \$secret = \$null
    \$parameters.UseSSL = \$true
    \$parameters.Authentication = 'Negotiate'
}
try {
    \$remote = New-PSSession @parameters
} catch {
    if (\$null -ne \$password) { \$password.Dispose() }
    \$failure = if (\$_.CategoryInfo.Category -in 'AuthenticationError', 'PermissionDenied') {
        'winrm_authentication'
    } else {
        'winrm_connect'
    }
    @{ error = \$failure } | ConvertTo-Json -Compress
    exit 0
} finally {
    \$parameters.Remove('Credential')
}
try {
    \$result = Invoke-Command -Session \$remote -ArgumentList (Decode '$sid'), (Decode '$input') -ScriptBlock {
        param([string] \$operatorSid, [string] \$payload)
        if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne \$operatorSid) {
            return @{ error = 'windows_identity' } | ConvertTo-Json -Compress
        }
        try {
            & {
$script
            } \$payload
        } catch {
            \$category = if (\$_.CategoryInfo.Category -eq 'PermissionDenied' -or
                \$_.Exception -is [UnauthorizedAccessException] -or
                (\$_.Exception -is [ComponentModel.Win32Exception] -and \$_.Exception.NativeErrorCode -eq 5)) {
                'windows_permission'
            } else {
                switch (\$_.Exception.Message) {
                    'The selected process has exited or changed. Refresh the list.' { 'process_changed' }
                    'Windows or YES Desk process is protected.' { 'process_protected' }
                    'Critical process or protection status unavailable.' { 'process_protected' }
                    default { 'operation_failed' }
                }
            }
            @{ error = \$category } | ConvertTo-Json -Compress
        }
    }
    [Console]::WriteLine(\$result)
} catch {
    @{ error = 'operation_failed' } | ConvertTo-Json -Compress
} finally {
    Remove-PSSession -Session \$remote -ErrorAction SilentlyContinue
    if (\$null -ne \$password) { \$password.Dispose() }
}
''';
    final executable = p.windows.join(
        systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    final encoded = encodePowerShell(command);
    final process = await Process.start(executable, [
      '-NoLogo',
      '-NoProfile',
      '-NonInteractive',
      '-OutputFormat',
      'Text',
      '-EncodedCommand',
      encoded,
    ]);
    final output = process.stdout.transform(utf8.decoder).join();
    // Discard raw PowerShell diagnostics, including CLIXML.
    final errors = process.stderr.drain<void>().then((_) => null);
    try {
      if (credential != null) {
        process.stdin.encoding = utf8;
        process.stdin.writeln(jsonEncode(
            {'login': credential.login, 'password': credential.password}));
      }
      await process.stdin.close().timeout(const Duration(seconds: 5));
      final result =
          await Future.wait<Object?>([process.exitCode, output, errors])
              .timeout(const Duration(seconds: 30));
      if (result[0] != 0) throw const WindowsAdminFailure('operation_failed');
      final response = jsonDecode(result[1] as String) as Map<String, dynamic>;
      if (response['error'] case final String code) {
        throw WindowsAdminFailure(code);
      }
      return {
        ...response,
        if (operation == 'service_list') 'allowed': auth['services'],
      };
    } on TimeoutException {
      throw const WindowsAdminFailure('timeout');
    } on FormatException {
      throw const WindowsAdminFailure('invalid_response');
    } finally {
      process.kill();
    }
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

class WindowsAdminFailure implements Exception {
  const WindowsAdminFailure(this.code, {this.windowsError});
  final String code;
  final int? windowsError;
}

String? windowsAdminError(Object error, String Function(String, String) text) {
  if (error is CorporateApiError) {
    return switch (error.statusCode) {
      401 => text('Sign in to YES Desk again.', 'Войдите в YES Desk заново.'),
      403 => text('Management denied this operation.',
          'Management запретил операцию. Проверьте права в AD и настройки операции.'),
      404 => text('The computer or required agent API is unavailable.',
          'Компьютер или необходимый API агента недоступен.'),
      409 => text('The agent is offline or does not support this operation.',
          'Агент не в сети или не поддерживает эту операцию.'),
      422 =>
        text('Invalid operation parameters.', 'Проверьте параметры операции.'),
      429 => text('There are too many pending operations.',
          'Слишком много операций в очереди. Повторите позже.'),
      503 => text('Directory authorization is unavailable.',
          'Не удалось проверить полномочия в AD.'),
      _ => text('Management could not authorize this request.',
          'Management не смог разрешить запрос.'),
    };
  }
  if (error is WindowsAdminFailure) {
    final message = switch (error.code) {
      'cancelled' => null,
      'target_changed' => text('The target changed. Refresh the list.',
          'Объект изменился. Обновите список.'),
      'network_scope' => text('The destination is outside corporate policy.',
          'Адрес назначения вне разрешённой корпоративной области.'),
      'result_unconfirmed' => text(
          'Windows accepted the request. The final state is unconfirmed.',
          'Windows приняла запрос. Итоговое состояние не подтверждено.'),
      'software_policy' => text(
          'The product or its approved removal method changed.',
          'Продукт или разрешённый способ удаления изменился.'),
      'installer_download' => text(
          'The agent could not download the installer.',
          'Агент не смог загрузить установщик.'),
      'installer_integrity' => text(
          'The installer failed the size or SHA-256 check.',
          'Размер или SHA-256 установщика не совпали.'),
      'installer_architecture' => text(
          'The installer architecture is incompatible.',
          'Архитектура установщика несовместима.'),
      'installer_authorization' => text(
          'Installation authorization expired or was revoked.',
          'Разрешение на установку истекло или отозвано.'),
      'installer_already_current' => text(
          'The same or a newer version is installed.',
          'Уже установлена эта или более новая версия.'),
      'installer_busy' => text('The previous installer is still running.',
          'Предыдущий установщик ещё работает.'),
      'agent_unsupported' => text('An enrolled agent is required.',
          'Требуется зарегистрированный агент.'),
      'job_revoked' => text('The job was revoked before execution.',
          'Задание отозвано до выполнения.'),
      'job_expired' => text('The job expired before execution.',
          'Задание истекло до выполнения.'),
      'job_unconfirmed' => text(
          'No execution result. Check the target before repeating.',
          'Результат не получен. Проверьте рабочую станцию перед повтором.'),
      'service_disabled' => text(
          'The service is disabled. Change its startup type before starting it.',
          'Служба отключена. Перед запуском измените тип запуска.'),
      'service_state' => text('The service state changed. Refresh the list.',
          'Состояние службы изменилось. Обновите список.'),
      'service_dependents' => text(
          'Other running services depend on this service.',
          'От этой службы зависят другие работающие службы.'),
      'protected' => text('Windows protects this process or service.',
          'Процесс или служба защищены.'),
      'not_found' => text('The requested object is unavailable.',
          'Запрошенный объект недоступен.'),
      'result_too_large' => text('The result exceeds the size limit.',
          'Результат превышает допустимый размер.'),
      'platform' => text('Windows is required.', 'Требуется Windows.'),
      'winrm_connect' => text(
          'WinRM sign-in failed. Check connectivity, credentials and the HTTPS certificate.',
          'Вход через WinRM не выполнен. Проверьте сеть, учётные данные и сертификат HTTPS.'),
      'winrm_authentication' => text(
          'WinRM denied the Windows sign-in. Check the account and remoting rights.',
          'WinRM отклонил вход. Проверьте учётную запись и права удалённого входа.'),
      'host_changed' => text(
          'The target address changed. Refresh the directory.',
          'Адрес целевой машины изменился. Обновите каталог.'),
      'windows_identity' => text('Windows authenticated a different account.',
          'Windows приняла учётную запись с другим SID. Укажите доменную учётную запись оператора YES Desk.'),
      'operator_identity' => text(
          'Windows could not verify the personal operator token.',
          'Не удалось подтвердить персональный токен оператора Windows.'),
      'file_identity' => text(
          'Windows could not create the authorized operator token.',
          'Windows не удалось получить персональный токен оператора.'),
      'file_tree_limit' => text('The folder exceeds the file operation limits.',
          'Каталог превышает ограничения файловой операции.'),
      'file_integrity' => text('The destination failed integrity verification.',
          'Не удалось подтвердить целостность копии.'),
      'file_delete_incomplete' => text(
          'Folder deletion stopped. Refresh to see the remaining entries.',
          'Удаление папки прервано. Обновите список оставшихся записей.'),
      'file_move_incomplete' => text(
          'The verified copy was saved. Some source entries could not be removed.',
          'Проверенная копия сохранена. Часть исходных записей удалить не удалось.'),
      'file_conflict' => text('An item with that name already exists.',
          'Запись с таким именем уже существует.'),
      'file_in_use' => text('Another process is using this file.',
          'Файл занят другим процессом.'),
      'file_not_empty' =>
        text('The directory is not empty.', 'Папка не пуста.'),
      'file_unsupported' => text(
          'This object uses file features that cannot be copied safely.',
          'Файл использует возможности, которые нельзя безопасно скопировать.'),
      'file_changed' => text('The file changed after it was opened.',
          'Файл изменился после открытия.'),
      'file_transfer' =>
        text('The file transfer failed.', 'Не удалось передать файл.'),
      'file_too_large' => text('The file exceeds the configured size limit.',
          'Размер файла превышает установленный предел.'),
      'file_scope' => text(
          'YES Desk protects this object or cannot verify its path safely.',
          'Объект защищён политикой YES Desk или его путь нельзя безопасно проверить.'),
      'maintenance_authorization' => text(
          'Management could not authorize this maintenance action.',
          'Не удалось подтвердить разрешение на действие обслуживания.'),
      'maintenance_unavailable' => text(
          'The maintenance executor is unavailable.',
          'Исполнитель обслуживания недоступен.'),
      'maintenance_replay' => text(
          'This maintenance job has already been received.',
          'Это задание обслуживания уже получено.'),
      'windows_permission' => text('Windows denied the operation.',
          'Windows запретила операцию. Проверьте права на целевой машине.'),
      'restart_unsupported' => text(
          'The application is not approved for restart.',
          'Перезапуск этого приложения не разрешён.'),
      'uninstaller_signature' => text(
          'Windows could not verify the uninstaller signature.',
          'Windows не подтвердила доверенную подпись деинсталлятора.'),
      'uninstaller_dependencies' => text(
          'The uninstall log changed or contains unsupported actions.',
          'Журнал деинсталляции изменился или содержит недопустимые действия.'),
      'restart_session_missing' => text(
          'The process has no interactive user session.',
          'Процесс не принадлежит интерактивному сеансу пользователя.'),
      'restart_not_approved' => text(
          'There is no approved restart policy for this executable and device.',
          'Для этого образа и устройства нет утверждённой политики перезапуска.'),
      'restart_arguments' => text(
          'The current arguments do not match the approved launch.',
          'Текущие аргументы не совпадают с утверждёнными.'),
      'restart_declined' => text(
          'The user declined the restart or did not respond.',
          'Пользователь отклонил перезапуск или не ответил.'),
      'restart_context' => text(
          'The original Windows user context could not be verified.',
          'Не удалось подтвердить исходный пользовательский контекст Windows.'),
      'restart_launch_failed' => text(
          'The old process ended but Windows did not confirm a new process.',
          'Старый процесс завершён. Windows не подтвердила запуск нового.'),
      'process_changed' => text('The process has changed. Refresh the list.',
          'Процесс завершился или сменился. Обновите список.'),
      'process_protected' =>
        text('The process is protected.', 'Процесс защищён от завершения.'),
      'timeout' => text(
          'The operation timed out. Check its state before retrying.',
          'Истекло время ожидания. Проверьте состояние операции перед повтором.'),
      'invalid_response' => text(
          'The workstation returned an invalid response.',
          'Рабочая станция вернула некорректный ответ.'),
      _ => text('Windows did not complete the operation.',
          'Windows не подтвердила выполнение операции.'),
    };
    final windowsError = error.windowsError;
    return message == null || windowsError == null
        ? message
        : '$message (Win32 $windowsError)';
  }
  if (error is StateError &&
      ['Corporate sign-in required', 'Corporate session ended']
          .contains(error.message)) {
    return text('Sign in to YES Desk again.', 'Войдите в YES Desk заново.');
  }
  if (error is StateError) return error.message.toString();
  return text('The operation failed.', 'Не удалось выполнить операцию.');
}

class WindowsCredentialDialog extends StatefulWidget {
  const WindowsCredentialDialog(
      {super.key,
      required this.host,
      required this.login,
      required this.text,
      this.explanation,
      this.showLogin = true});

  final String host;
  final String login;
  final String? explanation;
  final bool showLogin;
  final String Function(String, String) text;

  @override
  State<WindowsCredentialDialog> createState() =>
      _WindowsCredentialDialogState();
}

class _WindowsCredentialDialogState extends State<WindowsCredentialDialog> {
  late final _login = TextEditingController(
      text: widget.login.isEmpty ? '' : widget.login + '@mcm.ru');
  final _password = TextEditingController();

  @override
  void dispose() {
    _password.clear();
    _password.dispose();
    _login.dispose();
    super.dispose();
  }

  void _submit() {
    final login = _login.text.trim();
    if ((!widget.showLogin || login.isNotEmpty) && _password.text.isNotEmpty) {
      final result = (login: login, password: _password.text);
      _password.clear();
      Navigator.pop(context, result);
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
        title: Text(widget.text('Windows sign-in', 'Вход в Windows')),
        content: SizedBox(
          width: 360,
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Text(widget.host),
            if (widget.explanation case final String explanation)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 8),
                child: Text(explanation),
              ),
            if (widget.showLogin)
              TextField(
                controller: _login,
                autocorrect: false,
                decoration: InputDecoration(
                    labelText: widget.text(
                        'Domain account', 'Доменная учётная запись')),
              ),
            TextField(
              autofocus: true,
              controller: _password,
              obscureText: true,
              autocorrect: false,
              enableSuggestions: false,
              decoration: InputDecoration(
                  labelText: widget.text('Windows password', 'Пароль Windows')),
              onSubmitted: (_) => _submit(),
            ),
          ]),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(widget.text('Cancel', 'Отмена')),
          ),
          FilledButton(
            onPressed: _submit,
            child: Text(widget.text('Sign in', 'Войти')),
          ),
        ],
      );
}

/// Preserves the last result as the card switches tabs.
class WindowsReadTab extends StatefulWidget {
  const WindowsReadTab({
    super.key,
    required this.index,
    required this.visible,
    required this.builder,
  });

  final int index;
  final bool visible;
  final Widget Function(bool) builder;

  @override
  State<WindowsReadTab> createState() => _WindowsReadTabState();
}

class _WindowsReadTabState extends State<WindowsReadTab>
    with AutomaticKeepAliveClientMixin {
  @override
  bool get wantKeepAlive => true;

  @override
  Widget build(BuildContext context) {
    super.build(context);
    final controller = DefaultTabController.of(context);
    return AnimatedBuilder(
      animation: Listenable.merge([controller, controller.animation!]),
      builder: (context, _) => widget.builder(widget.visible &&
          controller.index == widget.index &&
          !controller.indexIsChanging &&
          controller.offset.abs() < 0.001),
    );
  }
}

List<Map> windowsResultRows(Map<String, dynamic> response) {
  final rows = response['rows'];
  if (rows is! List || rows.any((row) => row is! Map)) {
    throw const WindowsAdminFailure('invalid_response');
  }
  return List<Map>.from(rows);
}

String windowsUpdatedAt(DateTime time, String Function(String, String) text) =>
    text('Last updated', 'Последнее обновление') +
    ' · ' +
    formatYesDeskTime(time.toUtc().toIso8601String(), seconds: true);
