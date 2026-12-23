import 'package:flutter/material.dart';

import 'kit.dart';

/// Settings' Appearance (1.9.3): Automatic, Light or Dark, each with its own picture, like the
/// system's own setting. Bridge-free; the settings page saves the choice.
class AppearancePicker extends StatelessWidget {
  final ThemeMode mode;
  final void Function(ThemeMode mode) onPick;

  const AppearancePicker({super.key, required this.mode, required this.onPick});

  static const _choices = [
    (ThemeMode.system, 'Automatic'),
    (ThemeMode.light, 'Light'),
    (ThemeMode.dark, 'Dark'),
  ];

  @override
  Widget build(BuildContext context) => Wrap(spacing: Kit.s4, runSpacing: Kit.s4, children: [
        for (final (m, words) in _choices)
          Semantics(
            label: words,
            button: true,
            selected: m == mode,
            inMutuallyExclusiveGroup: true,
            excludeSemantics: true,
            onTap: () => onPick(m),
            child: InkWell(
              onTap: () => onPick(m),
              hoverColor: Kit.glass,
              focusColor: Kit.glass,
              borderRadius: BorderRadius.circular(Kit.radius + 4),
              child: Padding(
                padding: const EdgeInsets.all(Kit.s1),
                child: Column(mainAxisSize: MainAxisSize.min, children: [
                  Container(
                    foregroundDecoration: BoxDecoration(
                      // Both borders take the same room, so picking one moves nothing.
                      border: Border.all(color: m == mode ? Kit.paper : Kit.line, width: 2),
                      borderRadius: BorderRadius.circular(Kit.radius),
                    ),
                    child: ClipRRect(
                      borderRadius: BorderRadius.circular(Kit.radius),
                      child: AppearancePicture(mode: m),
                    ),
                  ),
                  const SizedBox(height: Kit.s2),
                  Text(words,
                      style: TextStyle(
                          color: Kit.paper,
                          fontSize: 14,
                          fontWeight: m == mode ? FontWeight.w700 : FontWeight.w400)),
                ]),
              ),
            ),
          ),
      ]);
}

/// A small Boring Remote window in one look. Automatic is half of each.
class AppearancePicture extends StatelessWidget {
  static const size = Size(132, 84);
  final ThemeMode mode;

  const AppearancePicture({super.key, required this.mode});

  @override
  Widget build(BuildContext context) => CustomPaint(size: size, painter: _Window(mode));
}

class _Window extends CustomPainter {
  final ThemeMode mode;
  const _Window(this.mode);

  @override
  void paint(Canvas canvas, Size size) {
    if (mode != ThemeMode.dark) _draw(canvas, size, KitColors.light);
    if (mode == ThemeMode.light) return;
    if (mode == ThemeMode.system) canvas.clipRect(Rect.fromLTRB(size.width / 2, 0, size.width, size.height));
    _draw(canvas, size, KitColors.dark);
  }

  void _draw(Canvas canvas, Size size, KitColors c) {
    void box(double x, double y, double w, double h, Color color, [double r = 2]) =>
        canvas.drawRRect(RRect.fromRectAndRadius(Rect.fromLTWH(x, y, w, h), Radius.circular(r)), Paint()..color = color);
    canvas.drawRect(Offset.zero & size, Paint()..color = c.line); // the desk behind the window
    box(12, 12, size.width - 12, size.height - 12, c.ink, 6);
    for (var i = 0; i < 3; i++) {
      canvas.drawCircle(Offset(21 + i * 8, 21), 2.5, Paint()..color = c.control);
    }
    box(20, 33, 34, 5, c.paper); // a title
    box(20, 44, 92, 10, c.glass, 3); // the box to type in
    box(20, 60, 50, 4, c.muted); // a row and its button
    box(88, 58, 24, 9, c.paper, 3);
  }

  @override
  bool shouldRepaint(_Window old) => old.mode != mode;
}
