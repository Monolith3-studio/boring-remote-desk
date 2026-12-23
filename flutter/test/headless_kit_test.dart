import 'dart:async';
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

  Finder switchOf(String title) =>
      find.descendant(of: find.widgetWithText(SwitchListTile, title), matching: find.byType(Switch));
  final headlessSwitch = switchOf(HeadlessWords.title);
  final advancedSwitch = switchOf(HeadlessWords.advancedMode);

  // 1.9.1 ticket 14: the Advanced mode switch took the collapsed "Advanced" header's place.
  Future<void> openAdvanced(WidgetTester tester) async {
    await tester.tap(find.text(HeadlessWords.advancedMode));
    await tester.pumpAndSettle();
  }

  testWidgets('Advanced mode starts off; turned on, the switch is off with its one help line', (tester) async {
    await tester.pumpWidget(app(section()));
    expect(find.text(HeadlessWords.advancedMode), findsOneWidget);
    expect(find.text(HeadlessWords.title), findsNothing);
    await openAdvanced(tester);
    expect(find.text(HeadlessWords.title), findsOneWidget);
    expect(find.text(HeadlessWords.help), findsOneWidget);
    expect(tester.widget<Switch>(headlessSwitch).value, isFalse);
  });

  testWidgets('turning it on sets it, and the switch shows on', (tester) async {
    await tester.pumpWidget(app(section()));
    await openAdvanced(tester);
    await tester.tap(headlessSwitch);
    await tester.pumpAndSettle();
    expect(set, [true]);
    expect(tester.widget<Switch>(headlessSwitch).value, isTrue);
  });

  testWidgets('while the settings lock is on, the switch can\'t be flipped', (tester) async {
    await tester.pumpWidget(app(section(locked: true)));
    await openAdvanced(tester);
    await tester.tap(headlessSwitch);
    await tester.tap(find.text(HeadlessWords.title));
    await tester.pumpAndSettle();
    expect(set, isEmpty);
    expect(tester.widget<Switch>(headlessSwitch).value, isFalse);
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

    testWidgets('Advanced mode off: no step', (tester) async {
      await tester.pumpWidget(app(mac(on: true)));
      expect(find.text(HeadlessWords.openFda), findsNothing);
      await openAdvanced(tester);
      expect(find.text(HeadlessWords.openFda), findsOneWidget);
    });

    testWidgets('turning it on shows the step; the button opens the pane; the line shows the real state',
        (tester) async {
      await tester.pumpWidget(app(mac()));
      await openAdvanced(tester);
      await tester.tap(headlessSwitch);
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

  group('Mac: ssh Full Disk Access step (1.9.1 ticket 13)', () {
    late bool granted;
    late bool? ssh;
    late int fdaProbes, sshProbes, sharing;

    setUp(() {
      granted = true;
      ssh = false;
      fdaProbes = sshProbes = sharing = 0;
    });

    HeadlessAccessSection mac({bool on = false, bool withSsh = true}) => HeadlessAccessSection(
          on: on,
          onChanged: (v) async => set.add(v),
          fullDiskAccess: () async {
            fdaProbes++;
            return granted;
          },
          openFullDiskAccess: () {},
          sshFullDiskAccess: withSsh
              ? () async {
                  sshProbes++;
                  return ssh;
                }
              : null,
          openSharing: withSsh ? () => sharing++ : null,
        );

    testWidgets('Advanced mode off: no ssh step', (tester) async {
      await tester.pumpWidget(app(mac(on: true)));
      expect(find.text(HeadlessWords.sshStep), findsNothing);
      expect(find.text(HeadlessWords.openSharing), findsNothing);
    });

    testWidgets('no ssh probe (Windows): no ssh step even when on', (tester) async {
      await tester.pumpWidget(app(mac(on: true, withSsh: false)));
      await openAdvanced(tester);
      expect(find.text(HeadlessWords.fdaStep), findsOneWidget);
      expect(find.text(HeadlessWords.sshStep), findsNothing);
      expect(find.text(HeadlessWords.openSharing), findsNothing);
    });

    testWidgets('turning it on shows the ssh step under the app\'s, and probes both', (tester) async {
      await tester.pumpWidget(app(mac()));
      await openAdvanced(tester);
      final before = (fdaProbes, sshProbes);
      await tester.tap(headlessSwitch);
      await tester.pumpAndSettle();
      expect(find.text(HeadlessWords.sshStep), findsOneWidget);
      expect(tester.getTopLeft(find.text(HeadlessWords.sshStep)).dy,
          greaterThan(tester.getTopLeft(find.text(HeadlessWords.fdaStep)).dy));
      expect(fdaProbes, greaterThan(before.$1));
      expect(sshProbes, greaterThan(before.$2));
    });

    testWidgets('Open Remote Login opens its sheet', (tester) async {
      await tester.pumpWidget(app(mac(on: true)));
      await openAdvanced(tester);
      await tester.tap(find.text(HeadlessWords.openSharing));
      expect(sharing, 1);
    });

    testWidgets('the line shows on and not on', (tester) async {
      await tester.pumpWidget(app(mac(on: true)));
      await openAdvanced(tester);
      expect(find.text(HeadlessWords.sshNotOn), findsOneWidget);
      expect(find.text(HeadlessWords.sshOn), findsNothing);
      ssh = true;
      await tester.tap(find.text(HeadlessWords.checkAgain));
      await tester.pumpAndSettle();
      expect(find.text(HeadlessWords.sshOn), findsOneWidget);
      expect(find.text(HeadlessWords.sshNotOn), findsNothing);
    });

    testWidgets('unknown (this app can\'t read TCC yet): the line hides', (tester) async {
      ssh = null;
      granted = false;
      await tester.pumpWidget(app(mac(on: true)));
      await openAdvanced(tester);
      expect(find.text(HeadlessWords.sshStep), findsOneWidget);
      expect(find.text(HeadlessWords.sshOn), findsNothing);
      expect(find.text(HeadlessWords.sshNotOn), findsNothing);
    });

    testWidgets('one Check again re-probes both', (tester) async {
      await tester.pumpWidget(app(mac(on: true)));
      await openAdvanced(tester);
      expect(find.text(HeadlessWords.checkAgain), findsOneWidget);
      final before = (fdaProbes, sshProbes);
      await tester.tap(find.text(HeadlessWords.checkAgain));
      await tester.pumpAndSettle();
      expect((fdaProbes, sshProbes), (before.$1 + 1, before.$2 + 1));
    });

    test('the step quotes the macOS label exactly', () {
      expect(HeadlessWords.sshStep, contains('“Allow full disk access for remote users”'));
      expect(HeadlessWords.sshStep, contains('“Remote Login”'));
    });
  });

  group('Advanced mode: the guided checklist (1.9.1 ticket 14)', () {
    const every = Duration(seconds: 2);
    late bool granted;
    late bool? ssh;
    late int fdaProbes, sshProbes;
    late List<bool> advanced;

    setUp(() {
      granted = false;
      ssh = null;
      fdaProbes = sshProbes = 0;
      advanced = [];
    });

    HeadlessAccessSection guide({bool on = false, bool advancedOn = true, bool locked = false, bool mac = true}) =>
        HeadlessAccessSection(
          on: on,
          onChanged: (v) async => set.add(v),
          locked: locked,
          advanced: advancedOn,
          onAdvancedChanged: (v) async => advanced.add(v),
          pollEvery: every,
          fullDiskAccess: mac
              ? () async {
                  fdaProbes++;
                  return granted;
                }
              : null,
          openFullDiskAccess: mac ? () {} : null,
          sshFullDiskAccess: mac
              ? () async {
                  sshProbes++;
                  return ssh;
                }
              : null,
          openSharing: mac ? () {} : null,
        );

    bool done(WidgetTester tester, int step) => tester.any(
        find.descendant(of: find.byKey(headlessStepKey(step)), matching: find.byIcon(Icons.check_circle)));

    test('the choice is a local option, on only as Y, and on by default once Headless access is', () {
      expect(kOptionAdvancedMode, 'boring-advanced-mode');
      expect(advancedModeOn('Y', headless: false), isTrue);
      expect(advancedModeOn('N', headless: true), isFalse);
      expect(advancedModeOn('yes', headless: true), isFalse);
      expect(advancedModeOn('', headless: true), isTrue);
      expect(advancedModeOn('', headless: false), isFalse);
    });

    testWidgets('off: only the Advanced mode switch, nothing below it', (tester) async {
      await tester.pumpWidget(app(guide(advancedOn: false)));
      expect(find.text(HeadlessWords.advancedMode), findsOneWidget);
      expect(find.text(HeadlessWords.advancedHelp), findsOneWidget);
      expect(find.text(HeadlessWords.progress(0, 3)), findsNothing);
      expect(find.text(HeadlessWords.title), findsNothing);
      expect(find.text(HeadlessWords.fdaStep), findsNothing);
      expect(find.text(HeadlessWords.sshStep), findsNothing);
    });

    testWidgets('on: the three steps in order under a progress heading', (tester) async {
      await tester.pumpWidget(app(guide()));
      await tester.pump();
      expect(find.text(HeadlessWords.progress(0, 3)), findsOneWidget);
      final y = [HeadlessWords.title, HeadlessWords.fdaStep, HeadlessWords.sshStep]
          .map((s) => tester.getTopLeft(find.text(s)).dy)
          .toList();
      expect(y[0], lessThan(y[1]));
      expect(y[1], lessThan(y[2]));
      expect(find.text(HeadlessWords.openFda), findsOneWidget);
      expect(find.text(HeadlessWords.openSharing), findsOneWidget);
      expect(find.text(HeadlessWords.checkAgain), findsOneWidget);
      expect([done(tester, 1), done(tester, 2), done(tester, 3)], [false, false, false]);
      expect(find.text(HeadlessWords.allSet), findsNothing);
    });

    testWidgets('flipping it saves the choice and shows or hides the checklist; Headless access stays as it was',
        (tester) async {
      await tester.pumpWidget(app(guide(on: true, advancedOn: false)));
      await tester.tap(advancedSwitch);
      await tester.pumpAndSettle();
      expect(advanced, [true]);
      expect(find.text(HeadlessWords.title), findsOneWidget);
      await tester.tap(advancedSwitch);
      await tester.pumpAndSettle();
      expect(advanced, [true, false]);
      expect(find.text(HeadlessWords.title), findsNothing);
      expect(set, isEmpty);
    });

    testWidgets('step 1 turns green with the Headless switch', (tester) async {
      await tester.pumpWidget(app(guide()));
      await tester.pump();
      expect(done(tester, 1), isFalse);
      await tester.tap(headlessSwitch);
      await tester.pump();
      expect(done(tester, 1), isTrue);
      expect(find.text(HeadlessWords.progress(1, 3)), findsOneWidget);
    });

    testWidgets('each Mac step turns green by itself within one poll after its switch goes on', (tester) async {
      await tester.pumpWidget(app(guide(on: true)));
      await tester.pump();
      expect(find.text(HeadlessWords.progress(1, 3)), findsOneWidget);
      expect(done(tester, 2), isFalse);

      granted = true;
      ssh = false; // with the app's Full Disk Access, sqlite3 can read ssh's switch
      await tester.pump(every);
      expect(done(tester, 2), isTrue);
      expect(done(tester, 3), isFalse);
      expect(find.text(HeadlessWords.progress(2, 3)), findsOneWidget);
      expect(find.text(HeadlessWords.sshNotOn), findsOneWidget);

      ssh = true;
      await tester.pump(every);
      expect(done(tester, 3), isTrue);
      expect(find.text(HeadlessWords.progress(3, 3)), findsOneWidget);
      expect(find.text(HeadlessWords.allSet), findsOneWidget);
    });

    testWidgets('step 3 says to finish step 2 first while the ssh answer is unknown', (tester) async {
      await tester.pumpWidget(app(guide(on: true)));
      await tester.pump();
      expect(find.text(HeadlessWords.sshAfterFda), findsOneWidget);
      expect(find.text(HeadlessWords.sshNotOn), findsNothing);
      granted = true;
      ssh = false;
      await tester.pump(every);
      expect(find.text(HeadlessWords.sshAfterFda), findsNothing);
      expect(find.text(HeadlessWords.sshNotOn), findsOneWidget);
    });

    testWidgets('polls only while on: switched off or gone, no more probes', (tester) async {
      await tester.pumpWidget(app(guide(advancedOn: false)));
      await tester.pump(every * 3);
      expect((fdaProbes, sshProbes), (0, 0));

      await tester.tap(advancedSwitch);
      await tester.pump();
      expect((fdaProbes, sshProbes), (1, 1));
      await tester.pump(every);
      await tester.pump(every);
      expect((fdaProbes, sshProbes), (3, 3));

      await tester.tap(advancedSwitch);
      await tester.pump();
      await tester.pump(every * 3);
      expect((fdaProbes, sshProbes), (3, 3));

      await tester.tap(advancedSwitch);
      await tester.pump();
      await tester.pumpWidget(app(const SizedBox()));
      final gone = (fdaProbes, sshProbes);
      await tester.pump(every * 3);
      expect((fdaProbes, sshProbes), gone);
    });

    testWidgets('a slow probe is never doubled up', (tester) async {
      var probes = 0;
      final answer = Completer<bool>(); // false: still off, so polling carries on
      await tester.pumpWidget(app(HeadlessAccessSection(
        on: true,
        onChanged: (_) async {},
        advanced: true,
        pollEvery: every,
        fullDiskAccess: () {
          probes++;
          return answer.future;
        },
      )));
      await tester.pump(every * 3);
      expect(probes, 1);
      answer.complete(false);
      await tester.pump();
      await tester.pump(every);
      expect(probes, 2);
    });

    testWidgets('once every Mac step is on, polling stops; Check again starts it if one went off', (tester) async {
      granted = true;
      ssh = true;
      await tester.pumpWidget(app(guide(on: true)));
      await tester.pump();
      expect(find.text(HeadlessWords.allSet), findsOneWidget);
      final all = (fdaProbes, sshProbes);
      await tester.pump(every * 3);
      expect((fdaProbes, sshProbes), all);

      ssh = false;
      await tester.tap(find.text(HeadlessWords.checkAgain));
      await tester.pump();
      expect(find.text(HeadlessWords.sshNotOn), findsOneWidget);
      ssh = true;
      await tester.pump(every);
      expect(done(tester, 3), isTrue);
      final again = (fdaProbes, sshProbes);
      await tester.pump(every * 3);
      expect((fdaProbes, sshProbes), again);
    });

    testWidgets('on by default: turning Headless off saves Advanced mode, so the checklist stays', (tester) async {
      // The page's own rule: the option ('' until chosen) and enable-headless, read on every build.
      var option = '', headless = true;
      await tester.pumpWidget(app(StatefulBuilder(
        builder: (context, setPage) => HeadlessAccessSection(
          on: headless,
          onChanged: (v) async => setPage(() => headless = v),
          advanced: advancedModeOn(option, headless: headless),
          onAdvancedChanged: (v) async => option = v ? 'Y' : 'N',
        ),
      )));
      expect(tester.widget<Switch>(advancedSwitch).value, isTrue);
      await tester.tap(headlessSwitch);
      await tester.pumpAndSettle();
      expect(headless, isFalse);
      expect(option, 'Y');
      expect(tester.widget<Switch>(advancedSwitch).value, isTrue);
      expect(find.text(HeadlessWords.title), findsOneWidget);
    });

    testWidgets('a new interval from the page takes effect', (tester) async {
      await tester.pumpWidget(app(guide(on: true)));
      await tester.pump();
      await tester.pumpWidget(app(HeadlessAccessSection(
        on: true,
        onChanged: (_) async {},
        advanced: true,
        pollEvery: every * 10,
        fullDiskAccess: () async {
          fdaProbes++;
          return false;
        },
        sshFullDiskAccess: () async => null,
      )));
      final before = fdaProbes;
      await tester.pump(every * 3);
      expect(fdaProbes, before);
      await tester.pump(every * 7);
      expect(fdaProbes, before + 1);
    });

    testWidgets('Check again still re-probes at once', (tester) async {
      await tester.pumpWidget(app(guide(on: true)));
      await tester.pump();
      final before = (fdaProbes, sshProbes);
      await tester.tap(find.text(HeadlessWords.checkAgain));
      await tester.pump();
      expect((fdaProbes, sshProbes), (before.$1 + 1, before.$2 + 1));
    });

    testWidgets('settings lock: the Headless switch stays locked, Advanced mode still works', (tester) async {
      await tester.pumpWidget(app(guide(locked: true, advancedOn: false)));
      await tester.tap(advancedSwitch);
      await tester.pumpAndSettle();
      expect(advanced, [true]);
      expect(tester.widget<Switch>(advancedSwitch).value, isTrue);
      await tester.tap(headlessSwitch);
      await tester.pumpAndSettle();
      expect(set, isEmpty);
      expect(tester.widget<Switch>(headlessSwitch).value, isFalse);
      await tester.tap(advancedSwitch);
      await tester.pumpAndSettle();
      expect(advanced, [true, false]);
    });

    testWidgets('Windows: only step 1, out of 1', (tester) async {
      await tester.pumpWidget(app(guide(mac: false)));
      await tester.pump();
      expect(find.text(HeadlessWords.advancedHelpPc), findsOneWidget);
      expect(find.text(HeadlessWords.progress(0, 1)), findsOneWidget);
      expect(find.text(HeadlessWords.fdaStep), findsNothing);
      expect(find.text(HeadlessWords.sshStep), findsNothing);
      await tester.tap(headlessSwitch);
      await tester.pump();
      expect(find.text(HeadlessWords.progress(1, 1)), findsOneWidget);
      expect(find.text(HeadlessWords.allSetPc), findsOneWidget);
    });

    testWidgets('a new value from the page replaces what the switch last set', (tester) async {
      await tester.pumpWidget(app(guide(advancedOn: false)));
      await tester.tap(advancedSwitch);
      await tester.pumpAndSettle();
      await tester.pumpWidget(app(guide(advancedOn: true)));
      await tester.pumpWidget(app(guide(advancedOn: false)));
      await tester.pump();
      expect(find.text(HeadlessWords.title), findsNothing);
      final hidden = (fdaProbes, sshProbes);
      await tester.pump(every * 3);
      expect((fdaProbes, sshProbes), hidden);
    });

    test('the copy reads progress plainly', () {
      expect(HeadlessWords.progress(2, 3), '2 of 3 done');
      expect(HeadlessWords.progress(0, 1), '0 of 1 done');
    });
  });

  test('Open Remote Login opens its sheet in System Settings > General > Sharing', () {
    expect(kSharingPane, 'x-apple.systempreferences:com.apple.Sharing-Settings.extension?Services_RemoteLogin');
  });

  group('the ssh Full Disk Access probe', () {
    test('2 is on', () {
      expect(parseSshFullDiskAccess(0, '2\n'), isTrue);
    });

    test('no row, 0 or another value is not on', () {
      expect(parseSshFullDiskAccess(0, ''), isFalse);
      expect(parseSshFullDiskAccess(0, '0\n'), isFalse);
      expect(parseSshFullDiskAccess(0, '3\n'), isFalse);
    });

    test('sqlite3 failing (no Full Disk Access for this app) is unknown', () {
      expect(parseSshFullDiskAccess(1, ''), isNull);
      expect(parseSshFullDiskAccess(1, '', 'Error: unable to open database "TCC.db": authorization denied'), isNull);
      expect(parseSshFullDiskAccess(0, '', 'Error: authorization denied'), isNull);
    });

    test('runs sqlite3 read-only on the system TCC database for sshd-keygen-wrapper, no shell', () async {
      final calls = <List<String>>[];
      final on = await sshFullDiskAccessOn(run: (exe, args) async {
        calls.add([exe, ...args]);
        return ProcessResult(0, 0, '2\n', '');
      });
      expect(on, isTrue);
      expect(calls, [
        [
          '/usr/bin/sqlite3',
          '-readonly',
          '/Library/Application Support/com.apple.TCC/TCC.db',
          "select auth_value from access where service='kTCCServiceSystemPolicyAllFiles' "
              "and client='/usr/libexec/sshd-keygen-wrapper'",
        ]
      ]);
    });

    test('passes the run\'s exit code and output through the parser', () async {
      expect(await sshFullDiskAccessOn(run: (_, __) async => ProcessResult(0, 0, '', '')), isFalse);
      expect(await sshFullDiskAccessOn(run: (_, __) async => ProcessResult(0, 1, '', 'Error: authorization denied')),
          isNull);
    });

    test('the settings page can pass it as the section\'s callback', () {
      expect(HeadlessAccessSection(on: true, onChanged: (_) async {}, sshFullDiskAccess: Platform.isMacOS ? sshFullDiskAccessOn : null),
          isA<HeadlessAccessSection>());
    });

    test('sqlite3 missing or not runnable: unknown', () async {
      expect(await sshFullDiskAccessOn(run: (exe, _) async => throw ProcessException(exe, [])), isNull);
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
