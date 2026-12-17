import 'package:flutter/foundation.dart';

/// Wired to the desktop client's existing local options at startup.
class WorkspaceUi {
  static String Function(String) read = (_) => '';
  static void Function(String, String) write = (_, __) {};
}

typedef RecentComputer = ({
  String device,
  String id,
  String name,
  bool? online
});

class RecentComputers extends ValueNotifier<List<RecentComputer>> {
  RecentComputers() : super(const []);

  Future<void> Function(RecentComputer)? reconnect;

  void remember(RecentComputer computer) {
    value = [
      computer,
      ...value.where((item) => item.device != computer.device).take(4)
    ];
  }

  void refresh(Map<String, Map<String, dynamic>> rows) {
    if (value.isEmpty) return;
    final byDevice = {for (final row in rows.values) row['device_id']: row};
    final updated = value.map((item) {
      final row = byDevice[item.device];
      return (
        device: item.device,
        id: item.id,
        name: item.name,
        online:
            row?['agent_registered'] == true ? (row?['online'] as bool?) : null
      );
    }).toList();
    if (!listEquals(updated, value)) value = updated;
  }

  void clear() => value = const [];
}

final recentComputers = RecentComputers();
