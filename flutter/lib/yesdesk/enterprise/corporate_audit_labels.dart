/// Keeps the audit codes intact on the server and translates them for display.
String corporateAuditLabel(Map entry, String Function(String, String) text,
    {bool includeDetails = true}) {
  final action = entry['action']?.toString() ?? '';
  final outcome = entry['outcome']?.toString() ?? '';
  final resultAction = action.endsWith('_result')
      ? action.substring(0, action.length - 7)
      : action;
  final verb = _actions[resultAction];
  final prefix = outcome.startsWith('receipt=')
      ? outcome.split(':').skip(1).join(':')
      : outcome;
  final colon = prefix.indexOf(':');
  final status = colon == -1 ? prefix : prefix.substring(0, colon);
  final result = _outcomes[status];
  final label = verb == null
      ? text(action, 'Событие аудита ($action)')
      : text(verb.$1, verb.$2);
  final state = result == null
      ? (includeDetails
          ? text(outcome, 'Статус ($outcome)')
          : text('Recorded', 'Записано'))
      : text(result.$1, result.$2);
  final context =
      result != null && colon >= 0 ? prefix.substring(colon + 1).trim() : '';
  return [label, state, if (includeDetails && context.isNotEmpty) context]
      .join(' · ');
}

const _actions = {
  'rds_identity': ('RDS identity check', 'Проверка идентичности RDS'),
  'rds_approval': ('RDS authorization and hotel', 'Допуск и отель RDS'),
  'read_rds_sessions': ('Read RDS sessions', 'Просмотр списка сеансов RDS'),
  'rds_shadow_view': ('RDP Shadow view', 'Просмотр RDP Shadow'),
  'rds_shadow_control': ('RDP Shadow control', 'Управление RDP Shadow'),
  'rds_shadow_client': ('MSTSC process', 'Процесс MSTSC'),
  'rds_shadow': ('RDP Shadow authorization', 'Проверка допуска RDP Shadow'),
  'login': ('Sign-in', 'Вход'),
  'ad_login': ('AD sign-in', 'Вход через AD'),
  'logout': ('Sign-out', 'Выход'),
  'ad_totp_setup': ('TOTP setup', 'Настройка TOTP'),
  'ad_session_revoked': ('Session revocation', 'Отзыв сеанса'),
  'session_grant_issue': ('Grant issuance', 'Выдача допуска'),
  'session_grant_identity': (
    'Operator identification',
    'Проверка личности оператора'
  ),
  'session_grant_redeem': ('Grant redemption', 'Применение допуска'),
  'session_grant_status': ('Grant validation', 'Проверка допуска'),
  'session_grant_terminal-open': (
    'Terminal authorization',
    'Допуск к терминалу'
  ),
  'session_grant_terminal-status': (
    'Terminal authorization check',
    'Проверка допуска к терминалу'
  ),
  'session_grant_terminal-started': ('Terminal launch', 'Запуск терминала'),
  'session_grant_terminal-closed': ('Terminal closed', 'Завершение терминала'),
  'session_grant_terminal-beta-open': (
    'Terminal (Beta) authorization',
    'Допуск к терминалу (Beta)'
  ),
  'session_grant_terminal-beta-started': (
    'Terminal (Beta) launch',
    'Запуск терминала (Beta)'
  ),
  'session_grant_terminal-beta-failed': (
    'Terminal (Beta) launch failed',
    'Ошибка запуска терминала (Beta)'
  ),
  'session_grant_terminal-beta-closed': (
    'Terminal (Beta) closed',
    'Завершение терминала (Beta)'
  ),
  'session_grant_connection-started': (
    'Desktop connection',
    'Удалённое подключение'
  ),
  'session_grant_connection-closed': (
    'Desktop connection',
    'Удалённое подключение'
  ),
  'session_grant_file-download': ('Download', 'Скачивание'),
  'session_grant_file-upload': ('Upload', 'Загрузка'),
  'session_grant_file-delete': (
    'Delete file or folder',
    'Удаление файла или папки'
  ),
  'session_grant_file-create': ('Create folder', 'Создание папки'),
  'session_grant_file-rename': (
    'Rename file or folder',
    'Переименование файла или папки'
  ),
  'session_grant_file-denied': ('File access', 'Доступ к файлам'),
  'session_grant_revoke': ('Grant revocation', 'Отзыв допуска'),
  'connection_consent': ('Attended connection', 'Подключение с подтверждением'),
  'connection_unattended': (
    'Unattended connection',
    'Подключение без подтверждения'
  ),
  'windows_events_system': ('System log', 'Журнал системы'),
  'windows_events_application': ('Application log', 'Журнал приложений'),
  'windows_events_security': ('Security log', 'Журнал безопасности'),
  'windows_process_list': ('Process list', 'Список процессов'),
  'windows_process_restart': ('Process restart', 'Перезапуск приложения'),
  'windows_process_stop': ('Process termination', 'Завершение процесса'),
  'windows_service_list': ('Service list', 'Список служб'),
  'windows_service_start': ('Service start', 'Запуск службы'),
  'windows_service_stop': ('Service stop', 'Остановка службы'),
  'windows_service_restart': ('Service restart', 'Перезапуск службы'),
  'windows_service_pause': ('Service pause', 'Приостановка службы'),
  'windows_service_continue': ('Service resume', 'Возобновление работы службы'),
  'windows_diagnostics': (
    'Workstation diagnostics',
    'Диагностика рабочей станции'
  ),
  'windows_service_mode': (
    'Service startup mode',
    'Изменение типа запуска службы'
  ),
  'windows_file_transfer_upload': (
    'Upload workstation file',
    'Загрузка файла на рабочую станцию'
  ),
  'windows_file_transfer_download': (
    'Download workstation file',
    'Скачивание файла с рабочей станции'
  ),
  'windows_file_change_mkdir': ('Create folder', 'Создание папки'),
  'windows_file_change_delete': ('Delete item', 'Удаление записи'),
  'windows_file_change_rename': ('Rename item', 'Переименование записи'),
  'windows_file_change_copy': ('Copy file', 'Копирование файла'),
  'windows_file_change_move': ('Move item', 'Перемещение записи'),
  'windows_file_list': (
    'Browse workstation files',
    'Просмотр файлов рабочей станции'
  ),
  'server_launch_permission': (
    'Server access check',
    'Проверка доступа к серверам'
  ),
  'windows_network_ping': ('Workstation ping', 'Ping с рабочей станции'),
  'windows_network_dns': ('Workstation DNS', 'Проверка DNS с рабочей станции'),
  'windows_print_cancel': ('Cancel print job', 'Отмена задания печати'),
  'windows_session_lock': ('Lock Windows session', 'Блокировка сеанса Windows'),
  'windows_session_notify': ('Notify user', 'Уведомление пользователя'),
  'windows_session_disconnect': ('Disconnect RDP', 'Отключение RDP'),
  'windows_session_logoff': ('Sign out user', 'Завершение сеанса пользователя'),
  'windows_software_candidates': (
    'Check removal options',
    'Проверка возможности удаления'
  ),
  'windows_software_install': (
    'Install or update software',
    'Установка и обновление ПО'
  ),
  'windows_software_remove': ('Uninstall software', 'Удаление программы'),
  'windows_maintenance_policy': ('Maintenance policy', 'Политика обслуживания'),
  'windows_removal_recipe': ('Uninstall recipe', 'Рецепт удаления'),
  'windows_software_remove_maintenance': (
    'Uninstall via device maintenance',
    'Удаление через обслуживание устройства'
  ),
  'windows_process_restart_maintenance': (
    'Managed application restart',
    'Перезапуск управляемого приложения'
  ),
  'windows_power_restart': (
    'Restart workstation',
    'Перезагрузка рабочей станции'
  ),
  'windows_power_shutdown': (
    'Shut down workstation',
    'Выключение рабочей станции'
  ),
  'windows_terminal_powershell': ('PowerShell', 'PowerShell'),
  'windows_terminal_cmd': ('CMD', 'CMD'),
  'windows_deployment_plan': ('Deployment plan', 'План развёртывания'),
  'windows_deployment_status': ('Deployment status', 'Статус развёртывания'),
  'read_device_history': ('Usage history', 'История использования'),
  'read_device_monitoring': ('Monitoring', 'Мониторинг'),
  'read_device_programs': ('Installed programs', 'Установленные программы'),
  'revoke_agent': ('Agent revocation', 'Отзыв регистрации агента'),
  'set_corporate_policy': (
    'Corporate access policy',
    'Политика корпоративного доступа'
  ),
  'register_transport': ('Transport registration', 'Регистрация транспорта'),
  'software_access': ('Software access', 'Доступ к ПО'),
  'software_package_approve': ('Package approval', 'Утверждение пакета'),
  'software_package_upload': ('Package upload', 'Загрузка пакета'),
  'software_category_save': ('Save category', 'Сохранение категории'),
  'software_product_save': ('Save product', 'Сохранение программы'),
  'software_product_archive': ('Archive product', 'Архивирование программы'),
  'software_inventory_refresh': (
    'Request software inventory',
    'Запрос инвентаризации ПО'
  ),
  'software_job_gpo_verified': ('Verify GPO', 'Проверка GPO'),
  'software_job_create': ('Create deployment', 'Создание задания'),
  'software_job_complete': ('Complete deployment', 'Выполнение задания'),
  'software_job_cancel': ('Cancel deployment', 'Отмена задания'),
  'software_job_retry': ('Retry deployment', 'Повтор задания'),
};

const _outcomes = {
  'ad_mfa': ('AD + TOTP confirmed', 'Вход AD + TOTP подтверждён'),
  'allowed': ('Allowed', 'Разрешено'),
  'requested': ('Requested', 'Запрошено'),
  'authorized': ('Authorized', 'Авторизовано'),
  'completed': ('Completed', 'Выполнено'),
  'unconfirmed': ('Unconfirmed', 'Результат не подтверждён'),
  'confirmed': ('Confirmed', 'Подтверждено'),
  'terminal_entitlement_revoked': (
    'Terminal access revoked',
    'Полномочия терминала отозваны'
  ),
  'mode_denied': ('Connection mode denied', 'Режим подключения не разрешён'),
  'started': ('Started', 'Начато'),
  'closed': ('Closed', 'Завершено'),
  'issued': ('Issued', 'Выдан'),
  'consumed': ('Redeemed', 'Применён'),
  'revoked': ('Revoked', 'Отозван'),
  'denied': ('Denied', 'Отказано'),
  'expired': ('Expired', 'Истёк срок действия'),
  'role_denied': ('Permission denied', 'Недостаточно полномочий'),
  'launch_allowed': ('Connection allowed', 'Подключение разрешено'),
  'directory_unavailable': ('Directory unavailable', 'AD недоступна'),
  'directory_entitlement_revoked': (
    'AD authorization revoked',
    'Полномочия AD отозваны'
  ),
  'entitlement_revoked': ('Authorization revoked', 'Полномочия отозваны'),
  'entitlement_denied': ('Authorization denied', 'Полномочия не подтверждены'),
  'operator_session_denied': (
    'Invalid operator session',
    'Сеанс оператора недействителен'
  ),
  'endpoint_proof_denied': (
    'Endpoint verification failed',
    'Проверка целевой машины не пройдена'
  ),
  'context_mismatch': (
    'Grant context changed',
    'Параметры подключения изменились'
  ),
  'grant_unavailable': ('Grant unavailable', 'Допуск недоступен'),
  'invalid_signature_or_format': (
    'Invalid grant signature or format',
    'Подпись или формат допуска недействительны'
  ),
  'managed_grant_required': (
    'Managed grant required',
    'Требуется управляемый допуск'
  ),
  'connection_already_issued': ('Grant already issued', 'Допуск уже выдан'),
  'unattended_disabled': (
    'Unattended disabled',
    'Доступ без подтверждения отключён'
  ),
  'running': ('Sent to agent', 'Выдано агенту'),
  'scheduled': ('Scheduled by Windows', 'Запланировано Windows'),
  'failed': ('Failed', 'Ошибка выполнения'),
  'queued': ('Queued', 'В очереди'),
  'pilot_self_approved': (
    'Self-approved for pilot',
    'Самостоятельно утверждён для пилота'
  ),
  'approved': ('Approved', 'Утверждено'),
  'verified': ('Verified', 'Проверено'),
  'requires_msi': ('MSI required', 'Требуется MSI'),
  'saved': ('Saved', 'Сохранено'),
  'archived': ('Archived', 'Архивировано'),
  'cancelled': ('Cancelled', 'Отменено'),
  'inventory_verified': ('Inventory verified', 'Инвентаризация подтверждена'),
};
