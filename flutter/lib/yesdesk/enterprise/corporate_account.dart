import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../theme.dart';

import 'admin_users.dart';
import 'corporate_session.dart';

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
  bool _activeDirectory = false;
  final _username = TextEditingController();
  final _password = TextEditingController();
  final _code = TextEditingController();

  Future<void> _changePassword(bool ru) async {
    String t(String en, String russian) => ru ? russian : en;
    var previous = '';
    var replacement = '';
    final submitted = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(t('Change password', 'Сменить пароль')),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          TextField(
              obscureText: true,
              enableSuggestions: false,
              autocorrect: false,
              onChanged: (value) => previous = value,
              decoration: InputDecoration(
                  labelText: t('Current password', 'Текущий пароль'))),
          TextField(
              obscureText: true,
              enableSuggestions: false,
              autocorrect: false,
              onChanged: (value) => replacement = value,
              decoration: InputDecoration(
                  labelText: t('New password (10+ characters)',
                      'Новый пароль (от 10 символов)'))),
        ]),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(t('Cancel', 'Отмена'))),
          TextButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(t('Save', 'Сохранить'))),
        ],
      ),
    );
    if (submitted != true || !mounted) return;
    try {
      await session.api('/v2/auth/password',
          method: 'PUT',
          body: {'current': previous, 'replacement': replacement});
      await session.signOut();
    } catch (_) {
      if (mounted)
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
              content: Text(t(
                  'Could not change password.', 'Не удалось сменить пароль.'))),
        );
    }
  }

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
      final setup = await session.signIn(username, password, _code.text,
          activeDirectory: _activeDirectory);
      if (setup != null && mounted) {
        final code = await _confirmTotpSetup(ru, setup.secret);
        if (code != null && mounted) {
          await session.signIn(username, password, code,
              activeDirectory: true, totpSetup: setup.challenge);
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
                            helperText: _activeDirectory
                                ? t('Leave blank to set up a new authenticator.',
                                    'Для первой настройки оставьте поле пустым.')
                                : null),
                      ),
                      CheckboxListTile(
                        contentPadding: EdgeInsets.zero,
                        title: Text(t('Sign in with Active Directory',
                            'Вход через Active Directory')),
                        value: _activeDirectory,
                        onChanged: session.signingIn
                            ? null
                            : (value) => setState(() {
                                  _activeDirectory = value == true;
                                  _loginError = null;
                                  _password.clear();
                                  _code.clear();
                                }),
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
              Text('${profile['display_name']} • ${profile['username']}'),
              Text('${profile['organization']}'),
              Text(switch (profile['role']) {
                'admin' => t('Administrator', 'Администратор'),
                'support' => t('Support', 'Специалист поддержки'),
                _ => t('Employee', 'Сотрудник'),
              }),
              Text(t('Session expires', 'Сеанс действителен до') +
                  ' ${DateTime.fromMillisecondsSinceEpoch(((profile['session_expires_at'] ?? profile['expires_at']) as int) * 1000)}'),
              if (session.persistenceFailed)
                Text(t(
                    'Windows could not save this session. Sign in again after restarting.',
                    'Windows не сохранила сеанс. После перезапуска войдите снова.')),
              Wrap(
                spacing: 8,
                children: [
                  if (session.isAdmin)
                    OutlinedButton(
                      onPressed: () => showDialog<void>(
                          context: context, builder: (_) => AdminUsers(ru: ru)),
                      child: Text(t('Administration → Users',
                          'Администрирование → Пользователи')),
                    ),
                  if (profile['managed_ad'] != true)
                    OutlinedButton(
                        onPressed: () => _changePassword(ru),
                        child: Text(t('Change password', 'Сменить пароль'))),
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
          final role = switch (profile['role']) {
            'admin' => t('Administrator', 'Администратор'),
            'support' => t('Support', 'Поддержка'),
            _ => t('Employee', 'Сотрудник'),
          };
          return PopupMenuButton<String>(
            tooltip: t('Account menu', 'Меню аккаунта'),
            onSelected: (action) async {
              if (action == 'users') {
                showDialog<void>(
                    context: context, builder: (_) => AdminUsers(ru: ru));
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
              if (corporateSession.isAdmin)
                PopupMenuItem(
                    value: 'users',
                    child: Text(t('Administration → Users',
                        'Администрирование → Пользователи'))),
            ],
            child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 210),
                child: Padding(
                    padding: const EdgeInsets.all(8),
                    child: Text('${profile['display_name']} · $role',
                        maxLines: 1, overflow: TextOverflow.ellipsis))),
          );
        });
  }
}
