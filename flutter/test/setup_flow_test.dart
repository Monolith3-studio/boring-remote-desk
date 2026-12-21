import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_hbb/desktop/kit/access.dart';
import 'package:flutter_hbb/desktop/kit/kit.dart';
import 'package:flutter_hbb/desktop/kit/password.dart';
import 'package:flutter_hbb/desktop/kit/setup.dart';
import 'package:flutter_hbb/desktop/kit/headless.dart' show kFullDiskAccessPane;
import 'package:flutter_hbb/desktop/kit/simple_settings.dart' show kDownloadUrl;
import 'package:flutter_hbb/desktop/widgets/license_key_field.dart';

Widget host(Widget w) => MaterialApp(theme: Kit.theme(), home: Scaffold(body: w));

/// What the service hands back from Generate in these tests (src/password_lock.rs shape).
const kMade = 'river-lamp-stone-maple-ocean-42';

/// A pretend computer: what is on, and what Setup did to it.
class Fake {
  bool service, screen, control, input, rule, ssh = false, headless = false, disk = false;
  bool? chose;
  final opened = <String>[], names = <String>[], steps = <int>[], copied = <String>[];
  int fixes = 0, done = 0;
  bool fixWorks = true;
  Fake({this.service = false, this.screen = false, this.control = false, this.input = false, this.rule = false});
  Fake.allOn() : this(service: true, screen: true, control: true, input: true, rule: true);

  late final checks = [
    AccessCheck(label: AccessWords.screen, why: '', read: () async => screen, fix: () async {}),
    for (final l in [AccessWords.on, AccessWords.running, AccessWords.listening])
      AccessCheck(
          label: l,
          why: '',
          read: () async => service,
          fix: () async {
            fixes++;
            service = fixWorks;
          }),
  ];

  SetupFlow flow({
    SetupPlatform platform = SetupPlatform.mac,
    bool nameSet = false,
    bool passwordSet = false,
    Future<String>? computerName,
    Future<String> Function()? generate,
    Future<String> Function(String)? setPassword,
    Future<MacAccess?> Function()? switchesNow,
    Future<bool> Function()? clearSwitches,
    Widget Function()? thisComputer,
    bool licenseSet = true,
    Future<String> Function(String key)? checkLicense,
    bool remoteLogin = false,
    bool scripts = false,
    bool ask = false,
    bool? full,
  }) =>
      SetupFlow(
        platform: platform,
        computerName: computerName ?? Future.value("Sam's MacBook Pro"),
        nameSet: nameSet,
        onName: (n) async => names.add(n),
        canSeeScreen: () => screen,
        canControl: () => control,
        canMonitorInput: () => input,
        remoteLoginOn: remoteLogin ? () async => ssh : null,
        headlessOn: () => headless,
        turnOnHeadless: scripts ? () async => headless = true : null,
        fullDiskAccess: scripts ? () async => disk : null,
        fullAccess: full,
        onFullAccess: ask ? (f) async => chose = f : null,
        switchesNow: switchesNow,
        clearSwitches: clearSwitches,
        openPane: opened.add,
        canBeReached: () async => rule,
        allowReach: () async {
          fixes++;
          rule = fixWorks;
        },
        passwordSet: passwordSet,
        generatePassword: generate ?? () async => kMade,
        setPassword: setPassword ?? (_) async => '',
        readyChecks: checks,
        thisComputer: thisComputer,
        onStep: steps.add,
        onDone: () => done++,
        copyText: (t) async => copied.add(t),
        licenseSet: licenseSet,
        checkLicense: checkLicense,
      );
}

String w(String key) => setupCopy[key]!;

/// Scrolls the button into view first, as a buyer would on a small window.
Future<void> tapText(WidgetTester tester, String text) async {
  await tester.ensureVisible(find.text(text));
  await tester.pump();
  await tester.tap(find.text(text));
  await tester.pumpAndSettle();
}

/// One more look at the computer.
Future<void> look(WidgetTester tester) async {
  await tester.pump(const Duration(seconds: 1));
  await tester.pumpAndSettle();
}

Future<void> open(WidgetTester tester, SetupFlow f) async {
  await tester.pumpWidget(host(f));
  await tester.pumpAndSettle();
}

/// The open step: the only one with its button showing.
bool isOpen(SetupStep s) => find
    .descendant(of: find.byKey(SetupFlow.stepKey(s)), matching: find.byType(FilledButton))
    .evaluate()
    .isNotEmpty;
bool isChecked(SetupStep s) => find
    .descendant(of: find.byKey(SetupFlow.stepKey(s)), matching: find.byIcon(Icons.check_circle))
    .evaluate()
    .isNotEmpty;

const mac = [SetupStep.name, SetupStep.service, SetupStep.screen, SetupStep.control, SetupStep.input, SetupStep.password];

void main() {
  group('the list', () {
    testWidgets('a new Mac, top to bottom: one step open at a time, each checks itself off', (tester) async {
      final mine = Fake();
      await open(tester, mine.flow());
      void at(int i) {
        for (var k = 0; k < mac.length; k++) {
          expect(isChecked(mac[k]), k < i, reason: '${mac[k]} at step $i');
          expect(isOpen(mac[k]), k == i, reason: '${mac[k]} at step $i');
        }
        expect(find.text('$i of 6 done'), findsOneWidget);
      }

      at(0);
      await tapText(tester, w('name.button'));
      expect(mine.names, ["Sam's MacBook Pro"]);
      at(1);
      await tapText(tester, w('service.button'));
      at(2);
      await tapText(tester, w('screen.button'));
      at(2); // clicking is not enough: the switch has to be on
      mine.screen = true;
      await look(tester);
      at(3);
      mine.control = true;
      await look(tester);
      at(4);
      mine.input = true;
      await look(tester);
      at(5);
      await tapText(tester, passwordCopy['generate']!);
      expect(find.text(kMade), findsOneWidget);
      expect(find.text(w('skip')), findsNothing, reason: 'it is made: nothing to skip');
      await tapText(tester, passwordCopy['saved.button']!);
      expect(find.text('6 of 6 done'), findsOneWidget);
      expect(find.text(w('list.done')), findsOneWidget);
      expect(mine.opened, [kScreenRecordingPane], reason: 'nothing opens by itself');
      expect(mine.steps, [0, 1, 2, 3, 4, 5]);
      await tapText(tester, w('list.next'));
      expect(find.text(w('ready.title')), findsOneWidget);
      expect(mine.done, 0);
      await tapText(tester, w('ready.done'));
      expect(mine.done, 1);
    });

    testWidgets('what is already on starts checked; everything on: nothing to do but go on', (tester) async {
      await open(tester, (Fake.allOn()..control = false).flow(nameSet: true, passwordSet: true));
      expect(find.text('5 of 6 done'), findsOneWidget);
      expect(isOpen(SetupStep.control), isTrue);
      await tester.pumpWidget(const SizedBox());
      await open(tester, Fake.allOn().flow(nameSet: true, passwordSet: true));
      expect(find.text('6 of 6 done'), findsOneWidget);
      expect(find.text(w('list.next')), findsOneWidget);
      expect(find.text(w('list.only')), findsNothing);
    });

    testWidgets('Quit & Reopen comes back to the same step', (tester) async {
      final mine = Fake(service: true, screen: true);
      await open(tester, mine.flow(nameSet: true));
      expect(isOpen(SetupStep.control), isTrue);
    });

    testWidgets('no step opens before the first look is back', (tester) async {
      final answer = Completer<MacAccess?>();
      await tester.pumpWidget(host(Fake().flow(nameSet: true, switchesNow: () => answer.future)));
      await tester.pump();
      expect(find.text(w('list.loading')), findsOneWidget);
      expect(mac.where(isOpen), isEmpty);
      answer.complete(const MacAccess(screen: true, control: true, input: true));
      await tester.pumpAndSettle();
      expect(isOpen(SetupStep.service), isTrue);
    });

    testWidgets('a small window scrolls to the open step', (tester) async {
      tester.view.physicalSize = const Size(420, 480);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await open(tester, (Fake.allOn()).flow(nameSet: true));
      expect(tester.takeException(), isNull);
      expect(tester.getRect(find.byKey(UnattendedPasswordPanel.makeKey)).bottom, lessThanOrEqualTo(480));
    });

    testWidgets('a step already on screen does not move the page, and the page fills a tall window', (tester) async {
      tester.view.physicalSize = const Size(800, 900);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      // Loose, as Home's own block gives it.
      await tester.pumpWidget(host(Align(alignment: Alignment.topLeft, child: Fake().flow())));
      await tester.pumpAndSettle();
      expect(tester.getRect(find.text(w('list.title'))).top, 32);
      expect(tester.getSize(find.byType(SingleChildScrollView)), const Size(800, 900));
    });

    testWidgets('only connecting from here: one click out', (tester) async {
      final mine = Fake();
      await open(tester, mine.flow());
      await tapText(tester, w('list.only'));
      expect(mine.done, 1);
    });

    testWidgets('stops looking once the list is behind it', (tester) async {
      var looks = 0;
      await open(
          tester,
          Fake.allOn().flow(
              nameSet: true,
              passwordSet: true,
              thisComputer: () => const Text('THE CARD'),
              switchesNow: () async {
                looks++;
                return const MacAccess(screen: true, control: true, input: true);
              }));
      await tapText(tester, w('list.next'));
      final then = looks;
      await tester.pump(const Duration(seconds: 3));
      expect(looks, then);
      await tester.pumpWidget(const SizedBox());
    });
  });

  group('skipping', () {
    testWidgets('says what it costs first, then moves on; the row brings it back', (tester) async {
      await open(tester, Fake.allOn().flow(nameSet: true));
      await tapText(tester, w('skip'));
      expect(find.text(w('password.skip.why')), findsOneWidget);
      await tapText(tester, w('skip.back'));
      expect(find.text(w('password.skip.why')), findsNothing);
      await tapText(tester, w('skip'));
      await tapText(tester, w('skip.confirm'));
      expect(find.text(w('skipped')), findsOneWidget);
      expect(find.text('5 of 6 done'), findsOneWidget, reason: 'skipped is not done');
      expect(find.text(w('list.skipped')), findsOneWidget);
      await tapText(tester, w('redo'));
      expect(isOpen(SetupStep.password), isTrue);
    });

    testWidgets('a skipped switch that goes on later still gets its check', (tester) async {
      final mine = Fake.allOn()..screen = false;
      await open(tester, mine.flow(nameSet: true, passwordSet: true));
      await tapText(tester, w('skip'));
      await tapText(tester, w('skip.confirm'));
      mine.screen = true;
      await look(tester);
      expect(find.text('6 of 6 done'), findsOneWidget);
    });
  });

  group('name', () {
    testWidgets('a blank name is refused with one thing to do; Change opens it again', (tester) async {
      final mine = Fake.allOn();
      await open(tester, mine.flow(passwordSet: true));
      await tester.enterText(find.byKey(SetupFlow.nameKey), '  ');
      await tapText(tester, w('name.button'));
      expect(find.text(w('name.blank')), findsOneWidget);
      expect(mine.names, isEmpty);
      await tester.enterText(find.byKey(SetupFlow.nameKey), ' Edit Bay 2 ');
      await tapText(tester, w('name.button'));
      expect(mine.names, ['Edit Bay 2']);
      await tapText(tester, w('change'));
      expect(isOpen(SetupStep.name), isTrue);
    });

    testWidgets('typing before the computer name arrives keeps what was typed', (tester) async {
      final name = Completer<String>();
      await open(tester, Fake().flow(computerName: name.future));
      await tester.enterText(find.byKey(SetupFlow.nameKey), 'Stage Left');
      name.complete('mac-mini');
      await tester.pumpAndSettle();
      expect(find.text('Stage Left'), findsOneWidget);
    });
  });

  group('let your other computers in', () {
    testWidgets('a No to the password box says what to do, and it can be tried again', (tester) async {
      final mine = Fake()..fixWorks = false;
      await open(tester, mine.flow(nameSet: true));
      await tapText(tester, w('service.button'));
      expect(find.text(w('service.failed')), findsOneWidget);
      expect(isOpen(SetupStep.service), isTrue);
      mine.fixWorks = true;
      await tapText(tester, w('service.button'));
      expect(isChecked(SetupStep.service), isTrue);
      expect(mine.fixes, 2);
    });

    testWidgets('it stays checked while a switch going on restarts the service', (tester) async {
      final mine = Fake(service: true);
      await open(tester, mine.flow(nameSet: true));
      mine.service = false;
      mine.screen = true;
      await look(tester);
      expect(isChecked(SetupStep.service), isTrue);
      expect(isOpen(SetupStep.control), isTrue);
    });
  });

  group("the Mac's switches", () {
    testWidgets('each button opens its own pane, and says what to do while it waits', (tester) async {
      final mine = Fake(service: true);
      await open(tester, mine.flow(nameSet: true));
      expect(find.text(w('allow.missing')), findsNothing);
      await tapText(tester, w('screen.button'));
      expect(find.text(w('allow.waiting')), findsOneWidget);
      expect(find.text(w('allow.missing')), findsOneWidget);
      mine.screen = true;
      await look(tester);
      await tapText(tester, w('control.button'));
      expect(find.text(w('allow.quit')), findsNothing, reason: 'macOS does not ask that for Accessibility');
      mine.control = true;
      await look(tester);
      await tapText(tester, w('input.button'));
      expect(mine.opened, [kScreenRecordingPane, kAccessibilityPane, kInputMonitoringPane]);
    });

    testWidgets('a switch that goes back off opens its step again', (tester) async {
      final mine = Fake(service: true, screen: true);
      await open(tester, mine.flow(nameSet: true));
      expect(isOpen(SetupStep.control), isTrue);
      mine.screen = false;
      await look(tester);
      expect(isOpen(SetupStep.screen), isTrue);
    });

    testWidgets('what macOS says now wins over the window; no answer falls back on it', (tester) async {
      final mine = Fake(service: true);
      MacAccess? now = const MacAccess(screen: true, control: false, input: false);
      await open(tester, mine.flow(nameSet: true, switchesNow: () async => now));
      expect(isOpen(SetupStep.control), isTrue);
      now = null;
      mine.screen = mine.control = true;
      await look(tester);
      expect(isOpen(SetupStep.input), isTrue);
    });

    testWidgets('on but still not working: offered after the click, and clearing starts over', (tester) async {
      final mine = Fake(service: true, screen: true);
      await open(
          tester,
          mine.flow(
              nameSet: true,
              clearSwitches: () async {
                mine.screen = false;
                return true;
              }));
      expect(find.text(AccessWords.stuckTitle), findsNothing);
      await tapText(tester, w('control.button'));
      expect(find.text(AccessWords.stuckTitle), findsOneWidget);
      await tapText(tester, AccessWords.stuckButton);
      expect(isOpen(SetupStep.screen), isTrue);
    });
  });

  group('password', () {
    testWidgets('a refusal says so and checks nothing off', (tester) async {
      await open(tester, Fake.allOn().flow(nameSet: true, generate: () async => ''));
      await tapText(tester, passwordCopy['generate']!);
      expect(find.text(passwordCopy['failed']!), findsOneWidget);
      expect(isChecked(SetupStep.password), isFalse);
    });

    testWidgets('a typed one: what the service refuses is said, what it takes is checked off', (tester) async {
      await open(tester,
          Fake.allOn().flow(nameSet: true, setPassword: (p) async => p == 'Tr0ut-river9' ? '' : 'Use at least 8 characters.'));
      await tapText(tester, passwordCopy['own']!);
      await tester.enterText(find.byKey(UnattendedPasswordPanel.typedKey), 'abc');
      await tapText(tester, passwordCopy['save']!);
      expect(find.text('Use at least 8 characters.'), findsOneWidget);
      await tester.enterText(find.byKey(UnattendedPasswordPanel.typedKey), 'Tr0ut-river9');
      await tapText(tester, passwordCopy['save']!);
      expect(isChecked(SetupStep.password), isTrue);
    });
  });

  group('Windows', () {
    testWidgets('four steps, no Mac switches, and the words say computer', (tester) async {
      final mine = Fake();
      await open(tester, mine.flow(platform: SetupPlatform.windows));
      expect(find.text('Set up this computer'), findsOneWidget);
      expect(find.text('0 of 4 done'), findsOneWidget);
      expect(find.byKey(SetupFlow.stepKey(SetupStep.screen)), findsNothing);
      await tapText(tester, w('name.button'));
      expect(find.text(w('service.note@windows')), findsOneWidget);
      mine.service = true;
      await look(tester);
      mine.fixWorks = false;
      await tapText(tester, w('reach.button'));
      expect(find.text(w('reach.failed')), findsOneWidget);
      mine.fixWorks = true;
      await tapText(tester, w('reach.button'));
      expect(isOpen(SetupStep.password), isTrue);
    });

    test('the rule commands: read without admin, add asks Windows once, path quoted', () {
      expect(windowsRuleShowArgs(),
          ['advfirewall', 'firewall', 'show', 'rule', 'name=Boring Remote Service', 'dir=in', 'verbose']);
      final add = windowsRuleAddArgs(r"C:\Program Files\BoringRemote\BoringRemote.exe");
      expect(add.take(2), ['-NoProfile', '-Command']);
      expect(add.last,
          "Start-Process -FilePath netsh -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList "
          "'advfirewall firewall add rule name=\"Boring Remote Service\" dir=in action=allow "
          "program=\"C:\\Program Files\\BoringRemote\\BoringRemote.exe\" enable=yes profile=any'");
      expect(windowsRuleAddArgs(r"C:\it's\BoringRemote.exe").last, contains(r"C:\it''s\BoringRemote.exe"));
    });

    test('the reach check counts the rule only when it is for this copy of Boring Remote', () {
      // `netsh advfirewall firewall show rule name="Boring Remote Service" dir=in verbose`, trimmed.
      const installed = 'Rule Name:                            Boring Remote Service\r\n'
          '----------------------------------------------------------------------\r\n'
          'Enabled:                              Yes\r\n'
          'Direction:                            In\r\n'
          r'Program:                              C:\Program Files\BoringRemote\BoringRemote.exe' '\r\n'
          'Action:                               Allow\r\n'
          'Ok.\r\n';
      expect(windowsRuleAllowsExe(installed, r'c:\program files\boringremote\BoringRemote.EXE'), isTrue);
      expect(windowsRuleAllowsExe(installed, r'D:\Portable\BoringRemote.exe'), isFalse); // a copy elsewhere
      expect(windowsRuleAllowsExe('No rules match the specified criteria.', r'C:\x\BoringRemote.exe'), isFalse);
      // Windows in another language names the line differently; the path is what counts.
      expect(windowsRuleAllowsExe(r'Programm:   D:\Portable\BoringRemote.exe', r'D:\Portable\BoringRemote.exe'),
          isTrue);
    });

    test("screen 1 starts from Windows' own computer name, in the case it was typed", () {
      expect(windowsComputerName({'COMPUTERNAME': 'FRONT-DESK'}, 'Front-Desk'), 'Front-Desk');
      expect(windowsComputerName({'COMPUTERNAME': 'FRONT-DESK'}, 'something-else'), 'FRONT-DESK');
      expect(windowsComputerName({}, 'Front-Desk'), 'Front-Desk');
    });

  });

    test('Setup shows until it has been finished once', () {
      expect(setupNeeded(''), isTrue);
      expect(setupNeeded('Y'), isTrue, reason: 'finished before 1.9.3: open once more for the new steps');
      expect(setupNeeded(kSetupDoneValue), isFalse);
    });

  test('no jargon in what the buyer reads', () {
    final banned = RegExp(r'\b(permission|permissions|accessibility api|port|firewall|ip|codec|tcc|daemon|id)\b',
        caseSensitive: false);
    // "Accessibility" alone is allowed: it is the macOS label the buyer must click. "Machine ID" is
    // the one thing a buyer types on the other computer to reach this one (1.8, glossary).
    final hits = [...setupCopy.values, ...passwordCopy.values]
        .where((w) => banned.hasMatch(w.replaceAll('Machine ID', '')))
        .toList();
    expect(hits, isEmpty);
  });

  test('t31 words: plain, no em dash, no jargon, and they say the switches come back off', () {
    const stuck = [
      AccessWords.stuckTitle,
      AccessWords.stuckBody,
      AccessWords.stuckButton,
      AccessWords.stuckDone,
      AccessWords.stuckFailed,
    ];
    final jargon = RegExp(r'\b(permission|permissions|tcc|tccutil|reset|grant|signature|daemon|agent|server)\b', caseSensitive: false);
    expect(stuck.where(jargon.hasMatch), isEmpty);
    expect([...stuck, ...setupCopy.values].where((w) => w.contains('\u2014') || w.contains('\u2013')), isEmpty);
    expect(AccessWords.stuckTitle, 'Switch is on but still not working?');
    expect(AccessWords.stuckBody, contains("You'll need to turn them back on."));
  });

  // v1.7 ticket 21: then the other computer.
  group('the other computer', () {
    Future<void> there(WidgetTester tester, Fake mine, {bool passwordSet = true, Widget? card}) async {
      await open(tester, mine.flow(nameSet: true, passwordSet: passwordSet, computerName: Future.value('Tori Laptop'), thisComputer: card == null ? null : () => card));
      if (!passwordSet) {
        await tapText(tester, w('skip'));
        await tapText(tester, w('skip.confirm'));
      }
      await tapText(tester, w('list.next'));
    }

    testWidgets("this computer's card, three steps, and the download link", (tester) async {
      final mine = Fake.allOn();
      await there(tester, mine, card: const Text('THE CARD'));
      expect(find.text('THE CARD'), findsOneWidget);
      expect(find.text(AccessWords.ready), findsNothing, reason: 'the card says Ready itself');
      expect(find.text('2. Click “Tori Laptop” in the list. Not there? Type the Machine ID.'), findsOneWidget);
      expect(find.text(w('ready.3')), findsOneWidget);
      await tapText(tester, w('ready.copy'));
      expect(mine.copied, [kSetupDownloadUrl]);
      expect(find.text(w('ready.copied')), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('no password: someone here clicks Allow', (tester) async {
      await there(tester, Fake.allOn(), passwordSet: false);
      expect(find.text(w('ready.3.none')), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('the card is made after the name is chosen', (tester) async {
      final mine = Fake.allOn();
      await open(tester, mine.flow(passwordSet: true, thisComputer: () => Text('CARD ${mine.names.last}')));
      await tester.enterText(find.byKey(SetupFlow.nameKey), 'FOH');
      await tapText(tester, w('name.button'));
      await tapText(tester, w('list.next'));
      expect(find.text('CARD FOH'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('something that went off since shows here with its Fix', (tester) async {
      final mine = Fake.allOn();
      await there(tester, mine, card: const Text('THE CARD'));
      mine.screen = false;
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      expect(find.text(AccessWords.notReady(AccessWords.screen)), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    });

    test('the download link is the one place the other computer gets the app', () {
      expect(kSetupDownloadUrl, 'https://theboringremote.com/download');
      expect(kSetupDownloadUrl, kDownloadUrl, reason: 'Setup and Settings give one link');
    });
  });

  group('license key (1.9.3)', () {
    Fake ready() => Fake(service: true, screen: true, control: true, input: true);

    testWidgets('the last step: typed any way, it is cleaned up, checked, and checks itself off', (tester) async {
      final sent = <String>[];
      final mine = ready();
      await open(tester, mine.flow(nameSet: true, passwordSet: true, licenseSet: false, checkLicense: (k) async {
        sent.add(k);
        return 'valid';
      }));
      expect(isOpen(SetupStep.license), isTrue);
      await tester.enterText(find.byKey(SetupFlow.licenseKey), ' bll 7k2m-qp4r_x9zt ');
      await tapText(tester, w('license.button'));
      expect(sent, ['BLL-7K2M-QP4R-X9ZT']);
      expect(isChecked(SetupStep.license), isTrue);
      expect(find.text(w('list.done')), findsOneWidget);
    });

    testWidgets('a key the store does not know says so and stays open', (tester) async {
      final mine = ready();
      await open(tester, mine.flow(nameSet: true, passwordSet: true, licenseSet: false, checkLicense: (_) async => 'unknown'));
      await tester.enterText(find.byKey(SetupFlow.licenseKey), 'BLL-0000-0000-0000');
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pumpAndSettle();
      expect(find.text(kLicenseKeyStatusText['unknown']!), findsOneWidget);
      expect(isOpen(SetupStep.license), isTrue);
    });

    testWidgets('no internet: the key is saved, so the step is done', (tester) async {
      final mine = ready();
      await open(tester, mine.flow(nameSet: true, passwordSet: true, licenseSet: false, checkLicense: (_) async => 'network'));
      await tester.enterText(find.byKey(SetupFlow.licenseKey), 'BLL-0000-0000-0000');
      await tapText(tester, w('license.button'));
      expect(isChecked(SetupStep.license), isTrue);
    });

    testWidgets('it can be skipped, and saying what that costs comes first', (tester) async {
      final mine = ready();
      await open(tester, mine.flow(nameSet: true, passwordSet: true, licenseSet: false, checkLicense: (_) async => 'valid'));
      await tapText(tester, w('skip'));
      expect(find.text(w('license.skip.why')), findsOneWidget);
      await tapText(tester, w('skip.confirm'));
      expect(isOpen(SetupStep.license), isFalse);
    });

    testWidgets('a key already saved starts checked; no check callback, no step', (tester) async {
      await open(tester, ready().flow(nameSet: true, passwordSet: true, licenseSet: true, checkLicense: (_) async => 'valid'));
      expect(isChecked(SetupStep.license), isTrue);
      await tester.pumpWidget(const SizedBox());
      await open(tester, ready().flow(nameSet: true, passwordSet: true));
      expect(find.byKey(SetupFlow.stepKey(SetupStep.license)), findsNothing);
    });
  });

  group('Remote Login (1.9.3)', () {
    Future<Fake> atRemoteLogin(WidgetTester tester, {SetupPlatform platform = SetupPlatform.mac}) async {
      final mine = Fake.allOn();
      await open(tester, mine.flow(platform: platform, nameSet: true, passwordSet: true, remoteLogin: true));
      return mine;
    }

    testWidgets('comes after the Mac switches; Open Remote Login opens its own sheet', (tester) async {
      final mine = await atRemoteLogin(tester);
      expect(isOpen(SetupStep.remoteLogin), isTrue);
      expect(find.text('6 of 7 done'), findsOneWidget);
      for (final k in ['remoteLogin.1', 'remoteLogin.2', 'remoteLogin.3', 'remoteLogin.locked']) {
        expect(find.text(w(k)), findsOneWidget, reason: k);
      }
      expect(find.text(w('remoteLogin.waiting')), findsNothing);
      await tapText(tester, w('remoteLogin.button'));
      expect(mine.opened, [kRemoteLoginPane]);
      expect(find.text(w('remoteLogin.waiting')), findsOneWidget);
      expect(isChecked(SetupStep.remoteLogin), isFalse); // clicking is not enough: port 22 has to answer
    });

    testWidgets('checks itself off once Remote Login is on', (tester) async {
      final mine = await atRemoteLogin(tester);
      mine.ssh = true;
      await look(tester);
      expect(isChecked(SetupStep.remoteLogin), isTrue);
      expect(find.text(w('list.done')), findsOneWidget);
    });

    testWidgets('locked by IT: skip says what it costs, then moves on', (tester) async {
      await atRemoteLogin(tester);
      await tapText(tester, w('skip'));
      expect(find.text(w('remoteLogin.skip.why')), findsOneWidget);
      await tapText(tester, w('skip.confirm'));
      expect(isOpen(SetupStep.remoteLogin), isFalse);
      expect(find.text(w('list.skipped')), findsOneWidget);
    });

    testWidgets('not on Windows, and not when the home page leaves it out', (tester) async {
      await atRemoteLogin(tester, platform: SetupPlatform.windows);
      expect(find.byKey(SetupFlow.stepKey(SetupStep.remoteLogin)), findsNothing);
      await open(tester, Fake.allOn().flow(nameSet: true, passwordSet: true));
      expect(find.byKey(SetupFlow.stepKey(SetupStep.remoteLogin)), findsNothing);
    });
  });

  group('Headless access and Full Disk Access (1.9.3)', () {
    Future<Fake> atScripts(WidgetTester tester, {SetupPlatform platform = SetupPlatform.mac}) async {
      final mine = Fake.allOn();
      await open(tester, mine.flow(platform: platform, nameSet: true, passwordSet: true, remoteLogin: true, scripts: true));
      return mine;
    }

    testWidgets('after the Mac switches: Headless, Full Disk Access, Remote Login, one click each', (tester) async {
      final mine = await atScripts(tester);
      expect(isOpen(SetupStep.headless), isTrue);
      expect(find.text('6 of 9 done'), findsOneWidget);
      await tapText(tester, w('headless.button'));
      expect(mine.headless, isTrue);
      expect(isChecked(SetupStep.headless), isTrue);
      expect(isOpen(SetupStep.fullDisk), isTrue);
      await tapText(tester, w('fullDisk.button'));
      expect(mine.opened, [kFullDiskAccessPane]);
      expect(isChecked(SetupStep.fullDisk), isFalse); // the switch has to be on
      mine.disk = true;
      await look(tester);
      expect(isChecked(SetupStep.fullDisk), isTrue);
      expect(isOpen(SetupStep.remoteLogin), isTrue);
      mine.ssh = true;
      await look(tester);
      expect(find.text(w('list.done')), findsOneWidget);
    });

    testWidgets('already on: both start checked', (tester) async {
      final mine = Fake.allOn()
        ..headless = true
        ..disk = true
        ..ssh = true;
      await open(tester, mine.flow(nameSet: true, passwordSet: true, remoteLogin: true, scripts: true));
      expect(isChecked(SetupStep.headless), isTrue);
      expect(isChecked(SetupStep.fullDisk), isTrue);
      expect(find.text(w('list.done')), findsOneWidget);
    });

    testWidgets('skipping Full Disk Access says what it costs', (tester) async {
      final mine = await atScripts(tester);
      await tapText(tester, w('headless.button'));
      await tapText(tester, w('skip'));
      expect(find.text(w('fullDisk.skip.why')), findsOneWidget);
      await tapText(tester, w('skip.confirm'));
      expect(isOpen(SetupStep.remoteLogin), isTrue);
      expect(mine.disk, isFalse);
    });

    testWidgets('Windows: Headless only', (tester) async {
      await atScripts(tester, platform: SetupPlatform.windows);
      expect(find.byKey(SetupFlow.stepKey(SetupStep.headless)), findsOneWidget);
      expect(find.byKey(SetupFlow.stepKey(SetupStep.fullDisk)), findsNothing);
      expect(find.byKey(SetupFlow.stepKey(SetupStep.remoteLogin)), findsNothing);
    });
  });

  group('Everything, or just screen and control (1.9.3)', () {
    SetupFlow asked(Fake f, {bool? full, SetupPlatform platform = SetupPlatform.mac}) =>
        f.flow(platform: platform, nameSet: true, passwordSet: true, remoteLogin: true, scripts: true, ask: true, full: full);

    testWidgets('asked right after the name; Everything walks every switch, Headless included', (tester) async {
      final mine = Fake(service: true);
      await open(tester, asked(mine));
      expect(isOpen(SetupStep.scope), isTrue);
      expect(find.text(w('scope.full.why')), findsOneWidget);
      await tapText(tester, w('scope.full'));
      expect(mine.chose, isTrue);
      expect(isOpen(SetupStep.screen), isTrue);
      for (final s in [SetupStep.headless, SetupStep.fullDisk, SetupStep.remoteLogin]) {
        expect(find.byKey(SetupFlow.stepKey(s)), findsOneWidget, reason: '$s');
      }
      mine
        ..screen = true
        ..control = true
        ..input = true;
      await look(tester);
      await tapText(tester, w('headless.button'));
      expect(mine.headless, isTrue);
      expect(isOpen(SetupStep.fullDisk), isTrue);
    });

    testWidgets('Just screen and control leaves scripts, files and Remote Login off the list', (tester) async {
      final mine = Fake(service: true);
      await open(tester, asked(mine));
      await tapText(tester, w('scope.basic'));
      expect(mine.chose, isFalse);
      for (final s in [SetupStep.headless, SetupStep.fullDisk, SetupStep.remoteLogin]) {
        expect(find.byKey(SetupFlow.stepKey(s)), findsNothing, reason: '$s');
      }
      mine
        ..screen = true
        ..control = true
        ..input = true;
      await look(tester);
      expect(find.text(w('list.done')), findsOneWidget);
      expect(mine.headless, isFalse);
    });

    testWidgets('a choice already made is kept (Quit & Reopen)', (tester) async {
      await open(tester, asked(Fake(service: true), full: false));
      expect(isChecked(SetupStep.scope), isTrue);
      expect(find.byKey(SetupFlow.stepKey(SetupStep.headless)), findsNothing);
      expect(isOpen(SetupStep.screen), isTrue);
    });

    test('the saved option reads Y, N or not asked', () {
      expect(setupFullChoice('Y'), isTrue);
      expect(setupFullChoice('N'), isFalse);
      expect(setupFullChoice(''), isNull);
    });
  });

  group('Setup again after an update, with someone connected in', () {
    testWidgets('Setup is held, but Home is one click away', (tester) async {
      var home = 0;
      final mine = Fake();
      await tester.pumpWidget(host(SetupOverHome(
          setup: AbsorbPointer(child: mine.flow()), setupBefore: true, onHome: () => home++)));
      await tester.pumpAndSettle();
      await tester.tap(find.text(w('list.only')), warnIfMissed: false);
      expect(mine.done, 0); // still held
      await tester.tap(find.text(w('home')));
      expect(home, 1);
      expect(mine.done, 0); // Setup is not finished: it comes back next time
    });

    testWidgets('a computer never set up has no way around Setup', (tester) async {
      await tester.pumpWidget(host(SetupOverHome(setup: Fake().flow(), setupBefore: false, onHome: () {})));
      await tester.pumpAndSettle();
      expect(find.text(w('home')), findsNothing);
    });
  });
}
