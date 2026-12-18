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
  tearDown(() => Kit.dark = false);

  for (final dark in [false, true]) {
    test('${dark ? 'dark' : 'light'} look: every text colour reads on every surface', () {
      Kit.dark = dark;
      expect(Kit.theme().brightness, dark ? Brightness.dark : Brightness.light);
      expect(Kit.theme().scaffoldBackgroundColor, Kit.ink);
      expect(Kit.ink.computeLuminance(), dark ? lessThan(0.03) : greaterThan(0.9));
      for (final surface in [Kit.ink, Kit.panel, Kit.glass]) {
        expect(ratio(Kit.paper, surface), greaterThan(7));
        expect(ratio(Kit.muted, surface), greaterThan(4.5));
        expect(ratio(Kit.ok, surface), greaterThan(4.5)); // Setup says "On" in it
      }
      expect(ratio(Kit.control, Kit.ink), greaterThan(3)); // a field's outline
      expect(ratio(Kit.control, Kit.panel), greaterThan(3)); // an off switch's outline, on a card too
      expect(ratio(Kit.paper, Kit.line), greaterThan(7)); // a selected row, a chat bubble
    });
  }

  test('1.9.2: the terminal stays dark, so a remote program\'s own colours read', () {
    final t = kitTerminalTheme;
    for (final c in [t.foreground, t.white, t.yellow, t.brightYellow, t.green]) {
      expect(ratio(c, t.background), greaterThan(4.5));
    }
  });
}
