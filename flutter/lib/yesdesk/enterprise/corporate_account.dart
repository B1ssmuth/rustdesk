import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../date_time.dart';
import '../theme.dart';

import 'corporate_session.dart';
import 'corporate_audit_labels.dart';
import 'software_workspace.dart';

class CorporateAccount extends StatefulWidget {
  const CorporateAccount({super.key, this.session});

  final CorporateSession? session;

  @override
  State<CorporateAccount> createState() => _CorporateAccountState();
}

class _CorporateAccountState extends State<CorporateAccount> {
  CorporateSession get session => widget.session ?? corporateSession;

  String? _loginError;
  bool _logoutFailed = false;
  final _username = TextEditingController();
  final _password = TextEditingController();
  final _code = TextEditingController();

  Future<void> _signIn(bool ru) async {
    if (!session.configured || session.signingIn) return;
    String t(String en, String russian) => ru ? russian : en;
    setState(() => _loginError = null);
    if (_username.text.trim().isEmpty || _password.text.isEmpty) {
      setState(() => _loginError =
          t('Enter your login and password.', 'Введите логин и пароль.'));
      return;
    }
    if (_code.text.isNotEmpty && _code.text.length != 6) {
      setState(() => _loginError =
          t('Enter all six TOTP digits.', 'Введите все шесть цифр TOTP.'));
      return;
    }
    try {
      final username = _username.text;
      final password = _password.text;
      final setup = await session.signIn(username, password, _code.text);
      if (setup != null && mounted) {
        final code = await _confirmTotpSetup(ru, setup.secret);
        if (code != null && mounted) {
          await session.signIn(username, password, code,
              totpSetup: setup.challenge);
        }
      }
    } catch (error) {
      if (mounted) {
        setState(() => _loginError = switch (error) {
              CorporateApiError(statusCode: 401) => t(
                  'Invalid login, password or TOTP.',
                  'Неверный логин, пароль или TOTP.'),
              CorporateApiError(statusCode: 403) =>
                t('Access denied.', 'Доступ запрещён.'),
              CorporateApiError(statusCode: 429) => t(
                  'Too many attempts. Try again later.',
                  'Слишком много попыток. Повторите позже.'),
              _ => t('Could not sign in. Check the connection and try again.',
                  'Не удалось войти. Проверьте соединение и повторите попытку.'),
            });
      }
    } finally {
      if (mounted) {
        _password.clear();
        _code.clear();
      }
    }
  }

  @override
  void dispose() {
    _username.dispose();
    _password.dispose();
    _code.dispose();
    super.dispose();
  }

  Future<String?> _confirmTotpSetup(bool ru, String secret) {
    String t(String en, String russian) => ru ? russian : en;
    var code = '';
    return showDialog<String>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          title: Text(t('Set up TOTP', 'Настройка TOTP')),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(t(
                  'Add this key to your authenticator app (6 digits, 30 seconds, SHA-1).',
                  'Добавьте ключ в приложение-аутентификатор (6 цифр, 30 секунд, SHA-1).')),
              const SizedBox(height: YesDeskSpace.sm),
              SelectableText(secret),
              const SizedBox(height: YesDeskSpace.sm),
              TextField(
                autofocus: true,
                keyboardType: TextInputType.number,
                inputFormatters: [
                  FilteringTextInputFormatter.digitsOnly,
                  LengthLimitingTextInputFormatter(6),
                ],
                onChanged: (value) => update(() => code = value),
                onSubmitted: (_) {
                  if (code.length == 6) Navigator.pop(context, code);
                },
                decoration:
                    InputDecoration(labelText: t('TOTP code', 'Код TOTP')),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(t('Cancel', 'Отмена')),
            ),
            FilledButton(
              onPressed:
                  code.length == 6 ? () => Navigator.pop(context, code) : null,
              child: Text(t('Confirm', 'Подтвердить')),
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final ru = Localizations.localeOf(context).languageCode == 'ru';
    String t(String en, String russian) => ru ? russian : en;
    return YesDeskTheme(
        child: ListenableBuilder(
      listenable: session,
      builder: (context, _) {
        final profile = session.profile;
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (profile == null) ...[
              if (!session.configured)
                Text(t('Corporate sign-in is unconfigured.',
                    'Корпоративный вход не настроен.')),
              if (_logoutFailed)
                Text(t('Could not complete sign-out.',
                    'Не удалось полностью завершить выход.')),
              if (session.configured) ...[
                FocusTraversalGroup(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      TextField(
                        controller: _username,
                        enabled: !session.signingIn,
                        autofocus: true,
                        textInputAction: TextInputAction.next,
                        decoration:
                            InputDecoration(labelText: t('Login', 'Логин')),
                      ),
                      const SizedBox(height: YesDeskSpace.md),
                      TextField(
                        controller: _password,
                        enabled: !session.signingIn,
                        obscureText: true,
                        enableSuggestions: false,
                        autocorrect: false,
                        textInputAction: TextInputAction.next,
                        decoration:
                            InputDecoration(labelText: t('Password', 'Пароль')),
                      ),
                      const SizedBox(height: YesDeskSpace.md),
                      TextField(
                        controller: _code,
                        enabled: !session.signingIn,
                        keyboardType: TextInputType.number,
                        inputFormatters: [
                          FilteringTextInputFormatter.digitsOnly,
                          LengthLimitingTextInputFormatter(6),
                        ],
                        textInputAction: TextInputAction.done,
                        onSubmitted: (_) => _signIn(ru),
                        decoration: InputDecoration(
                            labelText: t('TOTP code', 'Код TOTP'),
                            helperText: t(
                                'Leave blank to set up a new authenticator.',
                                'Для первой настройки оставьте поле пустым.')),
                      ),
                      if (_loginError != null)
                        Padding(
                          padding: const EdgeInsets.only(top: YesDeskSpace.sm),
                          child: Semantics(
                            liveRegion: true,
                            child: Text(_loginError!,
                                style: TextStyle(
                                    color:
                                        Theme.of(context).colorScheme.error)),
                          ),
                        ),
                      const SizedBox(height: YesDeskSpace.lg),
                      FilledButton(
                        onPressed: session.signingIn ? null : () => _signIn(ru),
                        child: Text(session.signingIn
                            ? t('Signing in…', 'Выполняется вход…')
                            : t('Sign in', 'Войти')),
                      ),
                    ],
                  ),
                ),
              ],
            ] else ...[
              Text('${profile['display_name']}',
                  style: Theme.of(context).textTheme.titleMedium),
              Text('${profile['login'] ?? profile['username']}'),
              Text('${t('Session expires', 'Сеанс действителен до')} '
                  '${formatYesDeskTime(profile['session_expires_at'] ?? profile['expires_at'], seconds: true)}'),
              if (session.persistenceFailed)
                Text(t(
                    'Windows could not save this session. Sign in again after restarting.',
                    'Windows не сохранила сеанс. После перезапуска войдите снова.')),
              Wrap(
                spacing: 8,
                children: [
                  OutlinedButton(
                    onPressed: () async {
                      setState(() => _logoutFailed = false);
                      try {
                        await session.signOut();
                      } catch (_) {
                        if (mounted) setState(() => _logoutFailed = true);
                      }
                    },
                    child: Text(t('Sign out', 'Выйти')),
                  ),
                ],
              ),
            ],
          ],
        );
      },
    ));
  }
}

class WorkspaceAccount extends StatelessWidget {
  const WorkspaceAccount({super.key, required this.ru});
  final bool ru;

  @override
  Widget build(BuildContext context) {
    String t(String en, String russian) => ru ? russian : en;
    void open() => showDialog<void>(
          context: context,
          builder: (context) => YesDeskTheme(
              child: AlertDialog(
            title: const Text('YES Desk Enterprise'),
            scrollable: true,
            content: const SizedBox(width: 375, child: CorporateAccount()),
            actions: [
              TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: Text(t('Close', 'Закрыть'))),
            ],
          )),
        );
    return ListenableBuilder(
        listenable: corporateSession,
        builder: (context, _) {
          final profile = corporateSession.profile;
          if (profile == null) {
            return OutlinedButton.icon(
                onPressed: open,
                icon: const Icon(Icons.login),
                label: Text(t('Sign in to IT', 'Войти в IT')));
          }
          return PopupMenuButton<String>(
            tooltip: t('Account menu', 'Меню аккаунта'),
            onSelected: (action) async {
              if (action == 'audit') {
                showDialog<void>(
                    context: context,
                    builder: (dialog) => ListenableBuilder(
                          listenable: corporateSession,
                          builder: (_, __) => corporateSession.canReadAudit
                              ? _CorporateAudit(ru: ru)
                              : AlertDialog(
                                  content: Text(t('Audit log unavailable.',
                                      'Журнал аудита недоступен.')),
                                  actions: [
                                    TextButton(
                                      onPressed: () => Navigator.pop(dialog),
                                      child: Text(t('Close', 'Закрыть')),
                                    ),
                                  ],
                                ),
                        ));
              } else if (action == 'software') {
                showDialog<void>(
                  context: context,
                  builder: (dialog) => Dialog.fullscreen(
                    child: ListenableBuilder(
                      listenable: corporateSession,
                      builder: (_, __) => corporateSession.canUseSoftware
                          ? SoftwareWorkspace(
                              key: ValueKey(
                                  corporateSession.softwarePermissions),
                              api: corporateSession.api,
                              session: corporateSession,
                              text: t,
                              close: () => Navigator.pop(dialog),
                            )
                          : Center(
                              child: TextButton(
                                onPressed: () => Navigator.pop(dialog),
                                child: Text(t('Close', 'Закрыть')),
                              ),
                            ),
                    ),
                  ),
                );
              } else if (action == 'signout') {
                try {
                  await corporateSession.signOut();
                } catch (_) {
                  if (context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(SnackBar(
                      content: Text(t('Could not complete sign-out.',
                          'Не удалось полностью завершить выход.')),
                    ));
                  }
                }
              } else {
                open();
              }
            },
            itemBuilder: (_) => [
              PopupMenuItem(
                  value: 'account',
                  child: Text(t('Account settings', 'Настройки аккаунта'))),
              PopupMenuItem(
                  value: 'signout', child: Text(t('Sign out', 'Выйти'))),
              if (corporateSession.canUseSoftware)
                PopupMenuItem(
                    value: 'software',
                    child: Text(t('Software deployment', 'Развёртывание ПО'))),
              if (corporateSession.canReadAudit)
                PopupMenuItem(
                    value: 'audit',
                    child: Text(t('Audit log', 'Журнал аудита'))),
            ],
            child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 210),
                child: Padding(
                    padding: const EdgeInsets.all(8),
                    child: Text('${profile['display_name']}',
                        maxLines: 1, overflow: TextOverflow.ellipsis))),
          );
        });
  }
}

class _CorporateAudit extends StatefulWidget {
  const _CorporateAudit({required this.ru});
  final bool ru;

  @override
  State<_CorporateAudit> createState() => _CorporateAuditState();
}

class _CorporateAuditState extends State<_CorporateAudit> {
  int _offset = 0;
  late Future<dynamic> _events = _load();

  String t(String en, String ru) => widget.ru ? ru : en;

  Future<dynamic> _load() =>
      corporateSession.api('/v2/audit', query: {'offset': '$_offset'});

  void _page(int delta) => setState(() {
        _offset += delta;
        _events = _load();
      });

  @override
  Widget build(BuildContext context) => AlertDialog(
        title: Text(t('Audit log', 'Журнал аудита')),
        content: SizedBox(
          width: 520,
          height: 360,
          child: FutureBuilder<dynamic>(
            future: _events,
            builder: (_, snapshot) {
              if (snapshot.hasError) {
                return Center(
                    child: Text(t('Audit log unavailable.',
                        'Журнал аудита недоступен.')));
              }
              if (snapshot.connectionState != ConnectionState.done) {
                return const Center(child: CircularProgressIndicator());
              }
              final events = snapshot.data as List;
              return Column(children: [
                Expanded(
                  child: events.isEmpty
                      ? Center(child: Text(t('No entries.', 'Записей нет.')))
                      : ListView(
                          children: [
                            for (final event in events)
                              ListTile(
                                title: Text([
                                  if (event['actor_display_name'] != null)
                                    event['actor_display_name'],
                                  (event['actor'] as String)
                                      .replaceFirst(RegExp(r'^ad:'), ''),
                                ].join(' · ')),
                                subtitle: Text(
                                  '${formatYesDeskTime(event['recorded_at'], seconds: true)}\n'
                                  '${corporateAuditLabel(event as Map, t)}\n${event['target']}',
                                ),
                              ),
                          ],
                        ),
                ),
                Row(mainAxisAlignment: MainAxisAlignment.end, children: [
                  IconButton(
                    tooltip: t('Newer entries', 'Более новые записи'),
                    onPressed: _offset == 0 ? null : () => _page(-100),
                    icon: const Icon(Icons.chevron_left),
                  ),
                  IconButton(
                    tooltip: t('Older entries', 'Более старые записи'),
                    onPressed: events.length < 100 ? null : () => _page(100),
                    icon: const Icon(Icons.chevron_right),
                  ),
                ]),
              ]);
            },
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(t('Close', 'Закрыть')),
          ),
        ],
      );
}
