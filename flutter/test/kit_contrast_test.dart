import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_hbb/desktop/kit/kit.dart';

double ratio(Color a, Color b) {
  final l = [a.computeLuminance(), b.computeLuminance()];
  return (l.reduce(max) + 0.05) / (l.reduce(min) + 0.05);
}

void main() {
  test('1.9.2: every text colour reads on every surface, and the page is not near-black', () {
    for (final surface in [Kit.ink, Kit.panel, Kit.glass]) {
      expect(ratio(Kit.paper, surface), greaterThan(7));
      expect(ratio(Kit.muted, surface), greaterThan(4.5));
    }
    expect(Kit.ink.computeLuminance(), greaterThan(0.02));
  });
}
