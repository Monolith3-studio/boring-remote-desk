import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_hbb/desktop/kit/kit.dart';
import 'package:flutter_hbb/desktop/kit/kit_extras.dart';

double ratio(Color a, Color b) {
  final l = [a.computeLuminance(), b.computeLuminance()];
  return (l.reduce(max) + 0.05) / (l.reduce(min) + 0.05);
}

void main() {
  test('1.9.2: the kit is light, and every text colour reads on every surface', () {
    expect(Kit.theme().brightness, Brightness.light);
    expect(Kit.ink.computeLuminance(), greaterThan(0.9));
    for (final surface in [Kit.ink, Kit.panel, Kit.glass]) {
      expect(ratio(Kit.paper, surface), greaterThan(7));
      expect(ratio(Kit.muted, surface), greaterThan(4.5));
      expect(ratio(Kit.ok, surface), greaterThan(4.5)); // Setup says "On" in it
    }
    expect(ratio(Kit.control, Kit.ink), greaterThan(3)); // a field's outline
    expect(ratio(Kit.paper, Kit.line), greaterThan(7)); // a selected row, a chat bubble
  });

  test('1.9.2: the terminal stays dark, so a remote program\'s own colours read', () {
    const t = kitTerminalTheme;
    for (final c in [t.foreground, t.white, t.yellow, t.brightYellow, t.green]) {
      expect(ratio(c, t.background), greaterThan(4.5));
    }
  });
}
