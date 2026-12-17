import 'package:flutter/widgets.dart';
import 'package:xterm/xterm.dart';

// xterm keeps a drag origin in viewport coordinates. Save the original cell
// so it continues to refer to the same line when the user scrolls.
class TerminalSelection extends TerminalController {
  TerminalSelection({
    required this.cellAt,
    required this.anchor,
    this.includeEndCell = false,
  });

  final CellOffset Function(Offset) cellAt;
  final CellAnchor Function(CellOffset) anchor;
  final bool includeEndCell;
  CellAnchor? _dragStart;
  Offset? dragPosition;
  bool dragging = false;

  void beginDrag(Offset position) {
    endDrag();
    _dragStart = anchor(cellAt(position));
  }

  void endDrag() {
    _dragStart?.dispose();
    _dragStart = null;
    dragPosition = null;
    dragging = false;
  }

  void dragTo(Offset position) {
    dragPosition = position;
    dragging = true;
    extendDrag();
  }

  void extendDrag() {
    final start = _dragStart;
    final position = dragPosition;
    if (dragging && position != null && start != null && start.attached) {
      _selectDrag(start, position);
    }
  }

  @override
  void setSelection(CellAnchor base, CellAnchor extent, {SelectionMode? mode}) {
    final start = _dragStart;
    final position = dragPosition;
    if (start != null && position != null) {
      base.dispose();
      extent.dispose();
      if (!start.attached) return;
      dragging = true;
      _selectDrag(start, position, mode: mode);
      return;
    }
    super.setSelection(base, extent, mode: mode);
  }

  void _selectDrag(CellAnchor start, Offset position, {SelectionMode? mode}) {
    var from = start.offset;
    var to = cellAt(position);
    if (includeEndCell) {
      // xterm ranges exclude the last cell. Include the cell under the mouse
      // when dragging forward, and include the anchor cell when going back.
      if (to.y > from.y || to.y == from.y && to.x >= from.x) {
        to = CellOffset(to.x + 1, to.y);
      } else {
        from = CellOffset(from.x + 1, from.y);
      }
    }
    super.setSelection(anchor(from), anchor(to), mode: mode);
  }

  @override
  void dispose() {
    endDrag();
    clearSelection();
    super.dispose();
  }
}
