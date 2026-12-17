import 'dart:async';
import 'dart:convert';
import 'package:desktop_multi_window/desktop_multi_window.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/main.dart';
import 'package:xterm/xterm.dart';

import 'model.dart';
import 'platform_model.dart';

class TerminalModel with ChangeNotifier {
  final String id; // peer id
  final FFI parent;
  final int terminalId;
  final bool corporate;
  ByteConversionSink? _decoder;
  String? terminalStatus;
  Timer? _openingTimeout;
  late final Terminal terminal;
  late final TerminalController terminalController;

  bool _terminalOpened = false;
  bool get terminalOpened => _terminalOpened;

  bool _disposed = false;

  final _inputBuffer = <String>[];
  // Buffer for output data received before terminal view has valid dimensions.
  // This prevents NaN errors when writing to terminal before layout is complete.
  final _pendingOutputChunks = <String>[];
  int _pendingOutputSize = 0;
  static const int _kMaxOutputBufferChars = 8 * 1024;
  // View ready state: true when terminal has valid dimensions, safe to write
  bool _terminalViewReady = false;

  bool get isPeerWindows => parent.ffiModel.pi.platform == kPeerPlatformWindows;

  void Function(int w, int h, int pw, int ph)? onResizeExternal;

  Future<void> _handleInput(String data) async {
    // If we press the `Enter` button on Android,
    // `data` can be '\r' or '\n' when using different keyboards.
    // Android -> Windows. '\r' works, but '\n' does not. '\n' is just a newline.
    // Android -> Linux. Both '\r' and '\n' work as expected (execute a command).
    // So when we receive '\n', we may need to convert it to '\r' to ensure compatibility.
    // Desktop -> Desktop works fine.
    // Check if we are on mobile or web(mobile), and convert '\n' to '\r'.
    final isMobileOrWebMobile = (isMobile || (isWeb && !isWebDesktop));
    if (isMobileOrWebMobile && isPeerWindows && data == '\n') {
      data = '\r';
    }
    if (_terminalOpened) {
      // Send user input to remote terminal
      try {
        var offset = 0;
        while (offset < data.length && _terminalOpened) {
          var end = offset + 16384;
          if (!corporate || end >= data.length) {
            end = data.length;
          } else if ((data.codeUnitAt(end) & 0xFC00) == 0xDC00) {
            end--;
          }
          await bind.sessionSendTerminalInput(
            sessionId: parent.sessionId,
            terminalId: terminalId,
            data: data.substring(offset, end),
          );
          offset = end;
        }
      } catch (e) {
        debugPrint('[TerminalModel] Error sending terminal input: $e');
      }
    } else if (!corporate) {
      debugPrint('[TerminalModel] Terminal not opened yet, buffering input');
      _inputBuffer.add(data);
    }
  }

  TerminalModel(this.parent, [this.terminalId = 0, this.corporate = false])
      : id = parent.id {
    if (corporate) {
      _decoder = const Utf8Decoder(allowMalformed: true).startChunkedConversion(
          StringConversionSink.from(_TerminalOutput(_writeToTerminal)));
    }
    terminal = Terminal(maxLines: 10000);
    terminalController = TerminalController();

    // Setup terminal callbacks
    terminal.onOutput = _handleInput;

    terminal.onResize = (w, h, pw, ph) async {
      // Validate all dimensions before using them
      if (w > 0 && h > 0 && pw > 0 && ph > 0) {
        debugPrint(
            '[TerminalModel] Terminal resized to ${w}x$h (pixel: ${pw}x$ph)');

        // This piece of code must be placed before the conditional check in order to initialize properly.
        onResizeExternal?.call(w, h, pw, ph);

        // Mark terminal view as ready and flush any buffered output on first valid resize.
        // Must be after onResizeExternal so the view layer has valid dimensions before flushing.
        if (!_terminalViewReady) {
          _markViewReady();
        }

        if (_terminalOpened) {
          // Notify remote terminal of resize
          try {
            await bind.sessionResizeTerminal(
              sessionId: parent.sessionId,
              terminalId: terminalId,
              rows: corporate ? h.clamp(1, 300).toInt() : h,
              cols: corporate ? w.clamp(1, 500).toInt() : w,
            );
          } catch (e) {
            debugPrint('[TerminalModel] Error resizing terminal: $e');
          }
        }
      } else {
        debugPrint(
            '[TerminalModel] Invalid terminal dimensions: ${w}x$h (pixel: ${pw}x$ph)');
      }
    };
  }

  void onReady() {
    parent.dialogManager.dismissAll();

    // Fire and forget - don't block onReady
    openTerminal().catchError((e) {
      debugPrint('[TerminalModel] Error opening terminal: $e');
    });
  }

  Future<void> openTerminal() async {
    if (_terminalOpened) return;
    // Request the remote side to open a terminal with default shell
    // The remote side will decide which shell to use based on its OS

    // Get terminal dimensions, ensuring they are valid
    int rows = 24;
    int cols = 80;

    if (terminal.viewHeight > 0) {
      rows = terminal.viewHeight;
    }
    if (terminal.viewWidth > 0) {
      cols = terminal.viewWidth;
    }

    debugPrint(
        '[TerminalModel] Opening terminal $terminalId, sessionId: ${parent.sessionId}, size: ${cols}x$rows');
    try {
      await bind
          .sessionOpenTerminal(
        sessionId: parent.sessionId,
        terminalId: terminalId,
        rows: rows,
        cols: cols,
      )
          .timeout(
        const Duration(seconds: 5),
        onTimeout: () {
          throw TimeoutException(
              'sessionOpenTerminal timed out after 5 seconds');
        },
      );
      debugPrint('[TerminalModel] sessionOpenTerminal called successfully');
    } catch (e) {
      debugPrint('[TerminalModel] Error calling sessionOpenTerminal: $e');
      // Optionally show error to user
      if (e is TimeoutException) {
        _writeToTerminal('Failed to open terminal: Connection timeout\r\n');
      }
    }
  }

  Future<void> openCorporateTerminal(String shell, String password) async {
    terminalStatus = translate('Connecting...');
    _openingTimeout = Timer(const Duration(seconds: 48), () {
      if (_disposed) return;
      _handleTerminalError({'message': 'yesdesk_terminal_start_failed'});
      unawaited(closeTerminal());
    });
    try {
      await bind.sessionOpenCorporateTerminal(
        sessionId: parent.sessionId,
        terminalId: terminalId,
        rows: terminal.viewHeight > 0
            ? terminal.viewHeight.clamp(1, 300).toInt()
            : 24,
        cols: terminal.viewWidth > 0
            ? terminal.viewWidth.clamp(1, 500).toInt()
            : 80,
        shell: shell,
        password: password,
      );
    } catch (_) {
      if (!_disposed)
        _handleTerminalError({'message': 'yesdesk_terminal_start_failed'});
    }
  }

  Future<void> sendVirtualKey(String data) async {
    return _handleInput(data);
  }

  Future<void> closeTerminal() async {
    if (_terminalOpened || corporate) {
      try {
        await bind
            .sessionCloseTerminal(
          sessionId: parent.sessionId,
          terminalId: terminalId,
        )
            .timeout(
          const Duration(seconds: 3),
          onTimeout: () {
            throw TimeoutException(
                'sessionCloseTerminal timed out after 3 seconds');
          },
        );
        debugPrint('[TerminalModel] sessionCloseTerminal called successfully');
      } catch (e) {
        debugPrint('[TerminalModel] Error calling sessionCloseTerminal: $e');
        // Continue with cleanup even if close fails
      }
      _terminalOpened = false;
      if (!_disposed) notifyListeners();
    }
  }

  static int getTerminalIdFromEvt(Map<String, dynamic> evt) {
    if (evt.containsKey('terminal_id')) {
      final v = evt['terminal_id'];
      if (v is int) {
        // Desktop and mobile send terminal_id as an int
        return v;
      } else if (v is String) {
        // Web sends terminal_id as a string
        final parsed = int.tryParse(v);
        if (parsed != null) {
          return parsed;
        } else {
          debugPrint(
              '[TerminalModel] Failed to parse terminal_id as integer: $v. Expected a numeric string.');
          return 0;
        }
      } else {
        // Unexpected type, log and handle gracefully
        debugPrint(
            '[TerminalModel] Unexpected terminal_id type: ${v.runtimeType}, value: $v. Expected int or String.');
        return 0;
      }
    } else {
      debugPrint('[TerminalModel] Event does not contain terminal_id');
      return 0;
    }
  }

  static bool getSuccessFromEvt(Map<String, dynamic> evt) {
    if (evt.containsKey('success')) {
      final v = evt['success'];
      if (v is bool) {
        // Desktop and mobile
        return v;
      } else if (v is String) {
        // Web
        return v.toLowerCase() == 'true';
      } else {
        // Unexpected type, log and handle gracefully
        debugPrint(
            '[TerminalModel] Unexpected success type: ${v.runtimeType}, value: $v. Expected bool or String.');
        return false;
      }
    } else {
      debugPrint('[TerminalModel] Event does not contain success');
      return false;
    }
  }

  void handleTerminalResponse(Map<String, dynamic> evt) {
    final String? type = evt['type'];
    final int evtTerminalId = getTerminalIdFromEvt(evt);

    // Only handle events for this terminal
    if (_disposed ||
        (evtTerminalId != terminalId &&
            !(corporate && evtTerminalId == 0 && type == 'error'))) {
      debugPrint(
          '[TerminalModel] Ignoring event for terminal $evtTerminalId (not mine)');
      return;
    }

    switch (type) {
      case 'opened':
        _handleTerminalOpened(evt);
        break;
      case 'data':
        _handleTerminalData(evt);
        break;
      case 'closed':
        _handleTerminalClosed(evt);
        break;
      case 'error':
        _handleTerminalError(evt);
        break;
    }
  }

  void _handleTerminalOpened(Map<String, dynamic> evt) {
    final bool success = getSuccessFromEvt(evt);
    final String message = evt['message']?.toString() ?? '';
    final String? serviceId = evt['service_id']?.toString();

    debugPrint(
        '[TerminalModel] Terminal opened response: success=$success, message=$message, service_id=$serviceId');

    _openingTimeout?.cancel();
    if (success) {
      _terminalOpened = true;
      if (corporate) {
        terminalStatus = translate('Connected');
        if (terminal.viewHeight > 0 && terminal.viewWidth > 0) {
          unawaited(_syncCorporateSize());
        }
        notifyListeners();
        return;
      }

      // On reconnect ("Reconnected to existing terminal"), server may replay recent output.
      // If this TerminalView instance is reused (not rebuilt), duplicate lines can appear.
      // We intentionally accept this tradeoff for now to keep logic simple.

      // Fallback: if terminal view is not yet ready but already has valid
      // dimensions (e.g. layout completed before open response arrived),
      // mark view ready now to avoid output stuck in buffer indefinitely.
      if (!_terminalViewReady &&
          terminal.viewWidth > 0 &&
          terminal.viewHeight > 0) {
        _markViewReady();
      }

      // Process any buffered input
      _processBufferedInputAsync().then((_) {
        notifyListeners();
      }).catchError((e) {
        debugPrint('[TerminalModel] Error processing buffered input: $e');
        notifyListeners();
      });

      final persistentSessions =
          evt['persistent_sessions'] as List<dynamic>? ?? [];
      if (kWindowId != null && persistentSessions.isNotEmpty) {
        DesktopMultiWindow.invokeMethod(
            kWindowId!,
            kWindowEventRestoreTerminalSessions,
            jsonEncode({
              'persistent_sessions': persistentSessions,
            }));
      }
    } else if (corporate) {
      _handleTerminalError({'message': 'yesdesk_terminal_start_failed'});
    } else {
      _writeToTerminal('Failed to open terminal: $message\r\n');
    }
  }

  Future<void> _syncCorporateSize() async {
    try {
      await bind.sessionResizeTerminal(
        sessionId: parent.sessionId,
        terminalId: terminalId,
        rows: terminal.viewHeight.clamp(1, 300).toInt(),
        cols: terminal.viewWidth.clamp(1, 500).toInt(),
      );
    } catch (error) {
      debugPrint('[TerminalModel] Could not update terminal size: $error');
    }
  }

  Future<void> _processBufferedInputAsync() async {
    final buffer = List<String>.from(_inputBuffer);
    _inputBuffer.clear();

    for (final data in buffer) {
      try {
        await bind.sessionSendTerminalInput(
          sessionId: parent.sessionId,
          terminalId: terminalId,
          data: data,
        );
      } catch (e) {
        debugPrint('[TerminalModel] Error sending buffered input: $e');
      }
    }
  }

  void _handleTerminalData(Map<String, dynamic> evt) {
    final data = evt['data'];

    if (data != null) {
      try {
        if (corporate) {
          if (!_terminalOpened) return;
          if (data is String) _decoder?.add(base64Decode(data));
          if (data is List) _decoder?.add(List<int>.from(data));
          return;
        }
        String text = '';
        if (data is String) {
          // Try to decode as base64 first
          try {
            final bytes = base64Decode(data);
            text = utf8.decode(bytes, allowMalformed: true);
          } catch (e) {
            // If base64 decode fails, treat as plain text
            text = data;
          }
        } else if (data is List) {
          // Handle if data comes as byte array
          text = utf8.decode(List<int>.from(data), allowMalformed: true);
        } else {
          debugPrint('[TerminalModel] Unknown data type: ${data.runtimeType}');
          return;
        }

        _writeToTerminal(text);
      } catch (e) {
        debugPrint('[TerminalModel] Failed to process terminal data: $e');
      }
    }
  }

  /// Write text to terminal, buffering if the view is not yet ready.
  /// All terminal output should go through this method to avoid NaN errors
  /// from writing before the terminal view has valid layout dimensions.
  void _writeToTerminal(String text) {
    if (!_terminalViewReady) {
      // If a single chunk exceeds the cap, keep only its tail.
      // Note: truncation may split a multi-byte ANSI escape sequence,
      // which can cause a brief visual glitch on flush. This is acceptable
      // because it only affects the pre-layout buffering window and the
      // terminal will self-correct on subsequent output.
      if (text.length >= _kMaxOutputBufferChars) {
        final truncated = text.substring(text.length - _kMaxOutputBufferChars);
        _pendingOutputChunks
          ..clear()
          ..add(truncated);
        _pendingOutputSize = truncated.length;
      } else {
        _pendingOutputChunks.add(text);
        _pendingOutputSize += text.length;
        // Drop oldest chunks if exceeds limit (whole chunks to preserve ANSI sequences)
        while (_pendingOutputSize > _kMaxOutputBufferChars &&
            _pendingOutputChunks.length > 1) {
          final removed = _pendingOutputChunks.removeAt(0);
          _pendingOutputSize -= removed.length;
        }
      }
      return;
    }
    terminal.write(text);
  }

  void _flushOutputBuffer() {
    if (_pendingOutputChunks.isEmpty) return;
    debugPrint(
        '[TerminalModel] Flushing $_pendingOutputSize buffered chars (${_pendingOutputChunks.length} chunks)');
    for (final chunk in _pendingOutputChunks) {
      terminal.write(chunk);
    }
    _pendingOutputChunks.clear();
    _pendingOutputSize = 0;
  }

  /// Mark terminal view as ready and flush buffered output.
  void _markViewReady() {
    if (_terminalViewReady) return;
    _terminalViewReady = true;
    _flushOutputBuffer();
  }

  void _handleTerminalClosed(Map<String, dynamic> evt) {
    final int exitCode = evt['exit_code'] ?? 0;
    _openingTimeout?.cancel();
    if (corporate) {
      terminalStatus = translate('Disconnected');
      _decoder?.close();
      _decoder = null;
    } else {
      _writeToTerminal('\r\nTerminal closed with exit code: $exitCode\r\n');
    }
    _terminalOpened = false;
    notifyListeners();
  }

  void _handleTerminalError(Map<String, dynamic> evt) {
    final String message = evt['message'] ?? 'Unknown error';
    if (corporate) {
      _openingTimeout?.cancel();
      _terminalOpened = false;
      final stage =
          RegExp(r'^yesdesk_terminal_stage:([a-z_]+):(-?[0-9]{1,10})$')
              .firstMatch(message);
      if (stage != null) {
        final reason = switch (stage[1]) {
          'pipe_create' ||
          'pipe_connect' ||
          'pipe_input' ||
          'pipe_output' ||
          'pipe_token_sid' ||
          'pipe_dacl' ||
          'pipe_create_input' ||
          'pipe_create_output' ||
          'pipe_open_input' ||
          'pipe_open_output' ||
          'pipe_connect_input' ||
          'pipe_connect_output' ||
          'pipe_pid_input' ||
          'pipe_pid_output' =>
            'yesdesk_terminal_pipe',
          'desktop_user32' ||
          'desktop_exports' ||
          'desktop_station' ||
          'desktop_thread' ||
          'desktop_flags' ||
          'desktop_visible' ||
          'desktop_name' ||
          'desktop_create_station' ||
          'desktop_select_station' ||
          'desktop_create_thread' ||
          'desktop_provision' ||
          'desktop_provision_identity' ||
          'desktop_provision_arguments' ||
          'desktop_provision_acl' ||
          'desktop_logon_sid' ||
          'desktop_session' => 'yesdesk_terminal_helper',
          'helper_loader' => 'yesdesk_terminal_helper_integrity',
          'helper_exit' ||
          'helper_arguments' ||
          'helper_bootstrap' ||
          'helper_desktop' ||
          'helper_session' ||
          'helper_create' ||
          'helper_environment' ||
          'helper_job' ||
          'helper_resume' =>
            'yesdesk_terminal_helper',
          'helper_ready' => 'yesdesk_terminal_helper_ready',
          'conpty' || 'conpty_io' => 'yesdesk_terminal_conpty',
          'shell_spawn' || 'shell_exit' => 'yesdesk_terminal_shell',
          _ => 'yesdesk_terminal_service',
        };
        final errorCode = stage[2] == '0' ? '' : ' · Windows ${stage[2]}';
        terminalStatus = '${translate(reason)} · ${stage[1]}$errorCode';
        notifyListeners();
        return;
      }
      terminalStatus = translate(switch (message) {
        'yesdesk_terminal_denied' ||
        'yesdesk_terminal_directory' ||
        'yesdesk_terminal_windows' ||
        'yesdesk_terminal_revoked' ||
        'yesdesk_terminal_beta_session' ||
        'yesdesk_terminal_beta_busy' =>
          message,
        _ => 'yesdesk_terminal_start_failed',
      });
      notifyListeners();
      return;
    }
    _writeToTerminal('\r\nTerminal error: $message\r\n');
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _openingTimeout?.cancel();
    _decoder = null;
    // Clear buffers to free memory
    _inputBuffer.clear();
    _pendingOutputChunks.clear();
    _pendingOutputSize = 0;
    // Terminal cleanup is handled server-side when service closes
    super.dispose();
  }
}

class _TerminalOutput implements Sink<String> {
  const _TerminalOutput(this.write);
  final void Function(String) write;

  @override
  void add(String data) => write(data);

  @override
  void close() {}
}
