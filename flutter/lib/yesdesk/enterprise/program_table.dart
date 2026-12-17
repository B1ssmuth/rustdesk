import 'dart:math' as math;

import 'package:flutter/material.dart';

/// One horizontal position drives the header and the visible rows. The
/// action and name cells stay outside that viewport.
class ProgramTable extends StatefulWidget {
  const ProgramTable(
      {super.key,
      required this.headings,
      required this.rowCount,
      required this.cells,
      required this.onOpen,
      this.action,
      this.owners});
  final List<String> headings;
  final int rowCount;
  final List<String> Function(int) cells;
  final Widget Function(int)? action;
  final String? Function(int)? owners;
  final ValueChanged<int>? onOpen;

  @override
  State<ProgramTable> createState() => _ProgramTableState();
}

class _ProgramTableState extends State<ProgramTable> {
  final _horizontal = ScrollController();
  final _vertical = ScrollController();

  @override
  void dispose() {
    _horizontal.dispose();
    _vertical.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) =>
      LayoutBuilder(builder: (context, bounds) {
        final theme = Theme.of(context);
        final scale = MediaQuery.textScalerOf(context);
        final actionWidth = widget.action == null ? 0.0 : 48.0;
        final space = math.max(0.0, bounds.maxWidth - actionWidth);
        final nameWidth = widget.headings.length == 1
            ? space
            : math.min(space * .52,
                (space * .25).clamp(scale.scale(145), scale.scale(285)));
        final viewport = space - nameWidth;
        final widths = <double>[];
        for (final heading in widget.headings.skip(1)) {
          final painter = TextPainter(
              text: TextSpan(text: heading, style: theme.textTheme.labelLarge),
              textDirection: Directionality.of(context),
              textScaler: scale)
            ..layout();
          widths.add(
              math.max(scale.scale(115), painter.width.ceilToDouble() + 24));
          painter.dispose();
        }
        final total = widths.fold<double>(0, (sum, w) => sum + w);
        final extra = widths.isEmpty
            ? 0.0
            : math.max(0.0, viewport - total) / widths.length;
        final overflow = total > viewport && widths.isNotEmpty;

        Widget label(String value, bool header) => Tooltip(
            message: value,
            child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
                child: Text(value,
                    style: header
                        ? theme.textTheme.labelLarge
                        : theme.textTheme.bodySmall,
                    maxLines: header ? 1 : 2,
                    overflow: TextOverflow.ellipsis)));

        return ScrollConfiguration(
            behavior:
                ScrollConfiguration.of(context).copyWith(scrollbars: false),
            child: Scrollbar(
                controller: _horizontal,
                thumbVisibility: overflow,
                scrollbarOrientation: ScrollbarOrientation.bottom,
                notificationPredicate: (n) => n.metrics.axis == Axis.horizontal,
                child: Scrollable(
                    controller: _horizontal,
                    axisDirection: AxisDirection.right,
                    viewportBuilder: (context, offset) {
                      offset.applyViewportDimension(viewport);
                      offset.applyContentDimensions(
                          0, math.max(0.0, total - viewport));
                      Widget row(List<String> cells, [int? index]) {
                        final owners =
                            index == null ? null : widget.owners?.call(index);
                        return Row(children: [
                          if (widget.action != null)
                            SizedBox(
                                width: actionWidth,
                                child: index == null
                                    ? null
                                    : widget.action!(index)),
                          SizedBox(
                              width: nameWidth,
                              child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    label(cells.first, index == null),
                                    if (owners != null) label(owners, false),
                                  ])),
                          Expanded(
                              child: SizedBox(
                                  height: scale.scale(index == null ? 32 : 46),
                                  child: ClipRect(
                                      child: AnimatedBuilder(
                                          animation: offset,
                                          child: Row(
                                              mainAxisSize: MainAxisSize.min,
                                              children: [
                                                for (int i = 0;
                                                    i < widths.length;
                                                    i++)
                                                  SizedBox(
                                                      width: widths[i] + extra,
                                                      child: label(cells[i + 1],
                                                          index == null)),
                                              ]),
                                          builder: (_, child) =>
                                              CustomSingleChildLayout(
                                                  delegate: _ColumnOffset(
                                                      offset.pixels),
                                                  child: child))))),
                        ]);
                      }

                      return Padding(
                          padding: EdgeInsets.only(bottom: overflow ? 14 : 0),
                          child: Column(children: [
                            row(widget.headings),
                            const Divider(height: 1),
                            Expanded(
                                child: Scrollbar(
                                    controller: _vertical,
                                    child: ListView.separated(
                                        controller: _vertical,
                                        itemCount: widget.rowCount,
                                        separatorBuilder: (_, __) =>
                                            const Divider(height: 1),
                                        itemBuilder: (_, i) => InkWell(
                                            onTap: widget.onOpen == null
                                                ? null
                                                : () => widget.onOpen!(i),
                                            child: row(widget.cells(i), i))))),
                          ]));
                    })));
      });
}

class _ColumnOffset extends SingleChildLayoutDelegate {
  const _ColumnOffset(this.x);
  final double x;
  @override
  BoxConstraints getConstraintsForChild(BoxConstraints constraints) =>
      BoxConstraints(maxHeight: constraints.maxHeight);
  @override
  Offset getPositionForChild(Size size, Size childSize) =>
      Offset(-x, (size.height - childSize.height) / 2);
  @override
  bool shouldRelayout(_ColumnOffset oldDelegate) => oldDelegate.x != x;
}
