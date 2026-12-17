// 1.9.3: Settings' Appearance: Automatic, Light or Dark, each with its own picture.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_hbb/desktop/kit/appearance.dart';
import 'package:flutter_hbb/desktop/kit/kit.dart';

Widget host(Widget w) => MaterialApp(theme: Kit.theme(), home: Scaffold(body: w));

void main() {
  tearDown(() => Kit.dark = false);

  testWidgets('three choices, a picture on each, the current one marked', (tester) async {
    await tester.pumpWidget(host(AppearancePicker(mode: ThemeMode.system, onPick: (_) {})));
    for (final w in ['Automatic', 'Light', 'Dark']) {
      expect(find.text(w), findsOneWidget);
    }
    expect(find.byType(AppearancePicture), findsNWidgets(3));
    bool on(String w) => tester
        .widgetList<Semantics>(find.byType(Semantics))
        .any((x) => x.properties.label == w && x.properties.selected == true);
    expect([on('Automatic'), on('Light'), on('Dark')], [true, false, false]);
  });

  testWidgets('a click picks that look', (tester) async {
    final got = <ThemeMode>[];
    await tester.pumpWidget(host(AppearancePicker(mode: ThemeMode.system, onPick: got.add)));
    await tester.tap(find.text('Dark'));
    await tester.tap(find.text('Light'));
    await tester.tap(find.text('Automatic'));
    expect(got, [ThemeMode.dark, ThemeMode.light, ThemeMode.system]);
  });

  test('the Light picture is light and the Dark one dark, whichever look is on', () {
    for (final dark in [false, true]) {
      Kit.dark = dark;
      expect(KitColors.light.ink.computeLuminance(), greaterThan(0.9));
      expect(KitColors.dark.ink.computeLuminance(), lessThan(0.03));
      expect(Kit.ink, dark ? KitColors.dark.ink : KitColors.light.ink);
    }
  });
}
