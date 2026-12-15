import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_hbb/desktop/kit/kit.dart';
import 'package:flutter_hbb/desktop/kit/mac_home.dart';
import 'package:flutter_hbb/desktop/kit/this_computer.dart';

const pass = 'river-lamp-stone-maple-ocean-42';

Widget host(Widget w) => MaterialApp(theme: Kit.theme(), home: Scaffold(body: w));

ThisComputerCard card({
  Future<bool> Function()? reachable,
  bool passwordSet = true,
  Future<String> Function()? show,
  VoidCallback? onSet,
}) =>
    ThisComputerCard(
        name: 'Edit Bay 2',
        machineId: () async => '123456789',
        reachable: reachable ?? () async => true,
        passwordSet: () => passwordSet,
        showPassword: show ?? () async => '$kShownOk$pass',
        onSetPassword: onSet);

String? clipboard;

void main() {
  setUp(() {
    clipboard = null;
    TestWidgetsFlutterBinding.ensureInitialized()
        .defaultBinaryMessenger
        .setMockMethodCallHandler(SystemChannels.platform, (c) async {
      if (c.method == 'Clipboard.setData') clipboard = (c.arguments as Map)['text'] as String;
      if (c.method == 'Clipboard.getData') return {'text': clipboard};
      return null;
    });
  });

  testWidgets('the Machine ID is on screen in groups, bigger than the rest, and copies without spaces', (tester) async {
    await tester.pumpWidget(host(card()));
    await tester.pump();
    expect(find.text('Ready'), findsOneWidget);
    expect(tester
            .widgetList<SelectableText>(find.byType(SelectableText))
            .firstWhere((w) => w.data == '123 456 789')
            .style!
            .fontSize, greaterThanOrEqualTo(28));
    await tester.tap(find.byKey(ThisComputerCard.idCopyKey));
    await tester.pump();
    expect(clipboard, '123456789');
    expect(find.text('Copied'), findsOneWidget);
  });

  testWidgets('the longest password stays on one line, and showing it moves nothing', (tester) async {
    const long = 'mountain-medicine-favorite-horrible-surprise-42';
    await tester.pumpWidget(host(card(show: () async => '$kShownOk$long')));
    await tester.pump();
    final eye = tester.getRect(find.byKey(ThisComputerCard.eyeKey)), size = tester.getSize(find.byType(ThisComputerCard));
    await tester.tap(find.byKey(ThisComputerCard.eyeKey));
    await tester.pump();
    expect(tester.getSize(find.text(long)).height, lessThan(40));
    expect(tester.getRect(find.byKey(ThisComputerCard.eyeKey)), eye);
    expect(tester.getSize(find.byType(ThisComputerCard)), size);
    await tester.tap(find.byKey(ThisComputerCard.eyeKey));
    await tester.pump();
  });

  testWidgets('a narrow window keeps the Machine ID on one line, and its buttons on screen', (tester) async {
    tester.view.physicalSize = const Size(420, 700);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(host(card()));
    await tester.pump();
    expect(tester.takeException(), isNull);
    expect(tester.getSize(find.text('123 456 789')).height, lessThan(60));
    expect(tester.getRect(find.byKey(ThisComputerCard.eyeKey)).right, lessThanOrEqualTo(420));
  });

  testWidgets('not reachable: the ID stays and says so, then turns Ready by itself', (tester) async {
    var up = false;
    await tester.pumpWidget(host(card(reachable: () async => up)));
    await tester.pump();
    expect(find.text('123 456 789'), findsOneWidget);
    expect(find.text('Not reachable right now'), findsOneWidget);
    up = true;
    await tester.pump(const Duration(seconds: 10));
    await tester.pump();
    expect(find.text('Ready'), findsOneWidget);
  });

  testWidgets('the password is dots until the eye, then hides on a second click or after 30 seconds', (tester) async {
    await tester.pumpWidget(host(card()));
    await tester.pump();
    expect(find.text(pass), findsNothing);
    expect(find.text(ThisComputerCard.dots), findsOneWidget);
    final eye = find.byKey(ThisComputerCard.eyeKey);
    await tester.tap(eye);
    await tester.pump();
    expect(find.text(pass), findsOneWidget);
    await tester.tap(eye);
    await tester.pump();
    expect(find.text(pass), findsNothing);
    await tester.tap(eye);
    await tester.pump();
    await tester.pump(const Duration(seconds: 30));
    await tester.pump();
    expect(find.text(pass), findsNothing);
  });

  testWidgets('another computer connecting hides it at once', (tester) async {
    var got = '$kShownOk$pass';
    await tester.pumpWidget(host(card(show: () async => got)));
    await tester.pump();
    await tester.tap(find.byKey(ThisComputerCard.eyeKey));
    await tester.pump();
    expect(find.text(pass), findsOneWidget);
    got = kShownSession;
    await tester.pump(const Duration(seconds: 2));
    await tester.pump();
    expect(find.text(pass), findsNothing);
    expect(find.text(thisComputerCopy['session']!), findsOneWidget);
  });

  testWidgets('a password with no saved copy says to change it once', (tester) async {
    var opened = 0;
    await tester.pumpWidget(host(card(show: () async => kShownNone, onSet: () => opened++)));
    await tester.pump();
    await tester.tap(find.byKey(ThisComputerCard.eyeKey));
    await tester.pump();
    expect(find.text(thisComputerCopy['none']!), findsOneWidget);
    await tester.tap(find.text(thisComputerCopy['change']!));
    expect(opened, 1);
  });

  testWidgets('Copy never shows it and empties the clipboard after a minute', (tester) async {
    await tester.pumpWidget(host(card()));
    await tester.pump();
    await tester.tap(find.byKey(ThisComputerCard.passwordCopyKey));
    await tester.pump();
    expect(clipboard, pass);
    expect(find.text(pass), findsNothing);
    await tester.pump(const Duration(seconds: 60));
    await tester.pump();
    expect(clipboard, '');
  });

  testWidgets('no password yet: one button to set it', (tester) async {
    var opened = 0;
    await tester.pumpWidget(host(card(passwordSet: false, onSet: () => opened++)));
    await tester.pump();
    expect(find.byKey(ThisComputerCard.eyeKey), findsNothing);
    await tester.tap(find.text(thisComputerCopy['set']!));
    expect(opened, 1);
  });

  for (final size in const [Size(800, 600), Size(620, 560)]) {
    testWidgets('Home with the card and the password shown fits $size', (tester) async {
      tester.view.physicalSize = size;
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(host(MacHome(
          macs: const [], onConnect: (_) {}, thisComputer: card())));
      await tester.pump();
      await tester.tap(find.byKey(ThisComputerCard.eyeKey));
      await tester.pump();
      expect(tester.takeException(), isNull);
      expect(tester.getTopLeft(find.text('123 456 789')).dy,
          lessThan(tester.getTopLeft(find.text('Connect to a computer')).dy));
      await tester.pumpWidget(const SizedBox());
    });
  }

  testWidgets('the Settings button says Settings beside a big gear', (tester) async {
    var taps = 0;
    await tester.pumpWidget(host(SizedBox(height: 27, child: Row(children: [SettingsButton(onTap: () => taps++)]))));
    expect(tester.widget<Icon>(find.byIcon(Icons.settings)).size, 22);
    await tester.tap(find.text('Settings'));
    expect(taps, 1);
    expect(tester.takeException(), isNull);
  });
}
