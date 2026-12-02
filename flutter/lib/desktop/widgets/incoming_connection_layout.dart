import 'package:flutter/material.dart';

class IncomingConnectionLayout extends StatefulWidget {
  const IncomingConnectionLayout({
    super.key,
    required this.padding,
    required this.children,
    this.onWindowHeight,
  });

  final EdgeInsets padding;
  final List<Widget> children;
  final ValueChanged<double>? onWindowHeight;

  @override
  State<IncomingConnectionLayout> createState() =>
      _IncomingConnectionLayoutState();
}

class _IncomingConnectionLayoutState extends State<IncomingConnectionLayout> {
  final _content = GlobalKey();
  bool _scheduled = false;

  void _reportHeight(double windowHeight) {
    if (_scheduled || widget.onWindowHeight == null) return;
    _scheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _scheduled = false;
      if (!mounted) return;
      final viewport = context.size;
      final content = _content.currentContext?.size;
      if (viewport == null || content == null || viewport.height == 0) return;
      final chrome = windowHeight - viewport.height;
      // The scroll view keeps every action reachable if content exceeds the cap.
      widget.onWindowHeight
          ?.call((chrome + content.height).clamp(140.0, 420.0));
    });
  }

  @override
  Widget build(BuildContext context) {
    final windowHeight = MediaQuery.sizeOf(context).height;
    _reportHeight(windowHeight);
    return NotificationListener<SizeChangedLayoutNotification>(
      onNotification: (_) {
        _reportHeight(windowHeight);
        return false;
      },
      child: SingleChildScrollView(
        primary: false,
        child: SizeChangedLayoutNotifier(
          key: _content,
          child: Padding(
            padding: widget.padding,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: widget.children,
            ),
          ),
        ),
      ),
    );
  }
}
