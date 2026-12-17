import 'dart:math' as math;

import 'package:flutter/material.dart';

/// Scrollable headers and lazily built rows for bounded workstation inventories.
class ManagementTable extends StatelessWidget {
  const ManagementTable({
    super.key,
    required this.headings,
    required this.rowCount,
    required this.cells,
    this.action,
    this.leadingAction = false,
    this.onOpen,
    this.primaryColumn,
  });

  final List<String> headings;
  final int rowCount;
  final List<String> Function(int) cells;
  final Widget Function(int)? action;
  final bool leadingAction;
  final ValueChanged<int>? onOpen;
  final int? primaryColumn;

  Widget _row(List<String> labels, TextStyle? style, [Widget? trailing]) =>
      Row(children: [
        if (action != null && leadingAction)
          SizedBox(width: 48, child: trailing),
        for (var index = 0; index < labels.length; index++)
          Expanded(
            flex: index == primaryColumn ? 2 : 1,
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
              child: Tooltip(
                message: labels[index],
                child: Text(labels[index],
                    maxLines: index == primaryColumn ? 4 : 2,
                    overflow: TextOverflow.ellipsis,
                    style: style),
              ),
            ),
          ),
        if (action != null && !leadingAction)
          SizedBox(width: 48, child: trailing),
      ]);

  @override
  Widget build(BuildContext context) => LayoutBuilder(
        builder: (context, bounds) {
          final theme = Theme.of(context);
          final width = math
              .max(
                  bounds.maxWidth,
                  (headings.length + (primaryColumn == null ? 0 : 1)) * 106 +
                      (action == null ? 0 : 48))
              .toDouble();
          return SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: SizedBox(
              width: width,
              height: bounds.maxHeight,
              child: Column(children: [
                _row(headings, theme.textTheme.labelLarge),
                const Divider(height: 1),
                Expanded(
                  child: ListView.separated(
                    itemCount: rowCount,
                    separatorBuilder: (_, __) => const Divider(height: 1),
                    itemBuilder: (_, index) => InkWell(
                      onTap: onOpen == null ? null : () => onOpen!(index),
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(minHeight: 38),
                        child: _row(cells(index), theme.textTheme.bodySmall,
                            action?.call(index)),
                      ),
                    ),
                  ),
                ),
              ]),
            ),
          );
        },
      );
}
