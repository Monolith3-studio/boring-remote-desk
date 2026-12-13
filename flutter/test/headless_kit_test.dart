import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/desktop/kit/headless.dart';
import 'package:flutter_hbb/desktop/kit/kit.dart';
import 'package:flutter_test/flutter_test.dart';

/// 1.9.0 ticket 07: Settings > Security > Advanced > Headless access (for scripts).
void main() {
  late List<bool> set;

  setUp(() => set = []);

  Widget app(Widget child) =>
      MaterialApp(theme: Kit.theme(), home: Scaffold(body: SingleChildScrollView(child: child)));

  HeadlessAccessSection section({bool on = false, bool locked = false}) => HeadlessAccessSection(
        on: on,
        locked: locked,
        onChanged: (v) async => set.add(v),
      );

  Future<void> openAdvanced(WidgetTester tester) async {
    await tester.tap(find.text(HeadlessWords.advanced));
    await tester.pumpAndSettle();
  }

  testWidgets('Advanced starts collapsed; opened, the switch is off with its one help line', (tester) async {
    await tester.pumpWidget(app(section()));
    expect(find.text(HeadlessWords.advanced), findsOneWidget);
    expect(find.text(HeadlessWords.title), findsNothing);
    await openAdvanced(tester);
    expect(find.text(HeadlessWords.title), findsOneWidget);
    expect(find.text(HeadlessWords.help), findsOneWidget);
    expect(tester.widget<Switch>(find.byType(Switch)).value, isFalse);
  });

  testWidgets('turning it on sets it, and the switch shows on', (tester) async {
    await tester.pumpWidget(app(section()));
    await openAdvanced(tester);
    await tester.tap(find.byType(Switch));
    await tester.pumpAndSettle();
    expect(set, [true]);
    expect(tester.widget<Switch>(find.byType(Switch)).value, isTrue);
  });

  testWidgets('while the settings lock is on, the switch can\'t be flipped', (tester) async {
    await tester.pumpWidget(app(section(locked: true)));
    await openAdvanced(tester);
    await tester.tap(find.byType(Switch));
    await tester.tap(find.text(HeadlessWords.title));
    await tester.pumpAndSettle();
    expect(set, isEmpty);
    expect(tester.widget<Switch>(find.byType(Switch)).value, isFalse);
  });

  group('Mac: Full Disk Access step', () {
    late bool granted;
    late int opened;

    setUp(() {
      granted = false;
      opened = 0;
    });

    HeadlessAccessSection mac({bool on = false}) => HeadlessAccessSection(
          on: on,
          onChanged: (v) async => set.add(v),
          fullDiskAccess: () async => granted,
          openFullDiskAccess: () => opened++,
        );

    testWidgets('off: no step', (tester) async {
      await tester.pumpWidget(app(mac()));
      await openAdvanced(tester);
      expect(find.text(HeadlessWords.openFda), findsNothing);
    });

    testWidgets('turning it on shows the step; the button opens the pane; the line shows the real state',
        (tester) async {
      await tester.pumpWidget(app(mac()));
      await openAdvanced(tester);
      await tester.tap(find.byType(Switch));
      await tester.pumpAndSettle();
      expect(find.text(HeadlessWords.fdaStep), findsOneWidget);
      expect(find.text(HeadlessWords.notGranted), findsOneWidget);
      await tester.tap(find.text(HeadlessWords.openFda));
      expect(opened, 1);
      granted = true;
      await tester.tap(find.text(HeadlessWords.checkAgain));
      await tester.pumpAndSettle();
      expect(find.text(HeadlessWords.granted), findsOneWidget);
      expect(find.text(HeadlessWords.notGranted), findsNothing);
    });

    testWidgets('already on and granted: says so', (tester) async {
      granted = true;
      await tester.pumpWidget(app(mac(on: true)));
      await openAdvanced(tester);
      expect(find.text(HeadlessWords.granted), findsOneWidget);
    });

    testWidgets('no probe (Windows): no step even when on', (tester) async {
      await tester.pumpWidget(app(section(on: true)));
      await openAdvanced(tester);
      expect(find.text(HeadlessWords.openFda), findsNothing);
    });
  });

  test('the button opens Privacy & Security > Full Disk Access', () {
    expect(kFullDiskAccessPane, 'x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles');
  });

  group('the Full Disk Access probe', () {
    late Directory dir;
    setUp(() => dir = Directory.systemTemp.createTempSync('fda-probe-'));
    tearDown(() => dir.deleteSync(recursive: true));

    test('a protected file this app can open: granted', () async {
      final f = File('${dir.path}/TCC.db')..writeAsStringSync('x');
      expect(await fullDiskAccessGranted(f.path), isTrue);
    });

    test('one it can\'t open: not granted', () async {
      final f = File('${dir.path}/TCC.db')..writeAsStringSync('x');
      await Process.run('chmod', ['000', f.path]);
      addTearDown(() => Process.run('chmod', ['600', f.path]));
      expect(await fullDiskAccessGranted(f.path), isFalse);
      expect(await fullDiskAccessGranted('${dir.path}/missing'), isFalse);
    });

    test('by default it reads the system TCC database, which only Full Disk Access opens', () {
      expect(kFullDiskAccessProbe, '/Library/Application Support/com.apple.TCC/TCC.db');
    });
  }, skip: Platform.isWindows);
}
