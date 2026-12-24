import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_hbb/desktop/kit/kit.dart';
import 'package:flutter_hbb/desktop/kit/lan_macs.dart';
import 'package:flutter_hbb/desktop/kit/mac_home.dart';

const macs = [
  MacEntry(name: 'Edit Bay 2', target: '123456789'),
  MacEntry(name: 'Stage Left', target: '987654321'),
];

const lan = [LanMac(name: 'edit-bay-2', ip: '192.168.1.20'), LanMac(name: 'stage-left', ip: '10.0.4.7')];

Widget host(MacHome home) => MaterialApp(theme: Kit.theme(), home: Scaffold(body: home));
Widget hostAny(Widget w) => MaterialApp(theme: Kit.theme(), home: Scaffold(body: w));

MacHome home({List<MacEntry> list = macs, void Function(String)? onConnect}) =>
    MacHome(
        macs: list,
        onConnect: onConnect ?? (_) {});

void main() {
  testWidgets('Home shows the Address box and Macs by name, with the Machine ID in groups under it (1.9.5)',
      (tester) async {
    await tester.pumpWidget(host(home()));
    expect(find.byKey(MacHome.addressKey), findsOneWidget);
    expect(find.text('Edit Bay 2'), findsOneWidget);
    expect(find.text('Stage Left'), findsOneWidget);
    expect(find.text('123 456 789'), findsOneWidget);
  });

  testWidgets('clicking a Mac connects to it', (tester) async {
    final got = <String>[];
    await tester.pumpWidget(host(home(onConnect: got.add)));
    await tester.ensureVisible(find.text('Stage Left'));
    await tester.tap(find.text('Stage Left'));
    expect(got, ['987654321']);
  });

  testWidgets('typing an IP and pressing Return connects to it', (tester) async {
    final got = <String>[];
    await tester.pumpWidget(host(home(onConnect: got.add)));
    await tester.enterText(find.byKey(MacHome.addressKey), ' 192.168.1.40 ');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    expect(got, ['192.168.1.40']);
  });

  testWidgets('typing a name narrows the Macs list', (tester) async {
    await tester.pumpWidget(host(home()));
    await tester.enterText(find.byKey(MacHome.addressKey), 'stage');
    await tester.pump();
    expect(find.text('Stage Left'), findsOneWidget);
    expect(find.text('Edit Bay 2'), findsNothing);
  });

  testWidgets('no Macs yet: says how to reach one', (tester) async {
    await tester.pumpWidget(host(home(list: const [])));
    expect(find.text('No other computers found on this network yet.'), findsOneWidget);
    expect(find.text('1. Open Boring Remote on the other computer and finish its Setup.'), findsOneWidget);
    expect(find.text('2. Check both are on the same Wi-Fi or network.'), findsOneWidget);
    expect(find.text('It shows up here by itself within a few seconds.'), findsOneWidget);
    expect(find.text(MacHome.emptyTypeIt), findsOneWidget);
  });

  testWidgets('Macs used before but none on this network: still says what to do (ticket 21)', (tester) async {
    await tester.pumpWidget(host(home()));
    expect(find.text('Edit Bay 2'), findsOneWidget);
    expect(find.text('No other computers found on this network yet.'), findsOneWidget);
  });

  testWidgets('the empty note goes once a Mac on this network answers, or while searching', (tester) async {
    await tester.pumpWidget(host(MacHome(macs: const [], lan: lan, onConnect: (_) {})));
    expect(find.text('No other computers found on this network yet.'), findsNothing);
    await tester.pumpWidget(host(home(list: const [])));
    await tester.enterText(find.byKey(MacHome.addressKey), 'edit');
    await tester.pump();
    expect(find.text('No other computers found on this network yet.'), findsNothing);
  });

  // v1.7 t26: the other end can be a PC, so Home says computer on the Mac build too.
  testWidgets('Mac build Home says computer about the Target, Mac about this one', (tester) async {
    await tester.pumpWidget(host(home(list: const [])));
    expect(find.text('Connect to a computer'), findsOneWidget);
    expect(find.text('On this network'), findsOneWidget);
    final hint = tester.widget<TextField>(find.byKey(MacHome.addressKey)).decoration?.hintText;
    expect(hint, 'Name or Machine ID, like 123 456 789');
    expect(tester.widgetList<Text>(find.byType(Text))
        .where((t) => (t.data ?? '').replaceAll('Machine ID', '').contains('Mac')), isEmpty); // 1.8 glossary term
    expect(find.textContaining('outside the building'), findsNothing); // 1.9.2: in Settings > Advanced
    expect(find.textContaining('Tailscale'), findsNothing);
  });

  // v1.7 t26: one machine reached by name, Wi-Fi, wired and Tailscale is one row.
  group('oneEntryPerMachine', () {
    List<String> targets(List<MacEntry> list) => [for (final m in oneEntryPerMachine(list)) m.target];

    test('the same trust key under four addresses is one entry, the newest', () {
      expect(
          targets(const [
            MacEntry(name: 'm1-d2', target: '100.70.1.2', identity: 'pk1'),
            MacEntry(name: 'm1-d2', target: 'm1-d2', identity: 'pk1'),
            MacEntry(name: 'other', target: '10.0.0.9', identity: 'pk2'),
            MacEntry(name: 'm1-d2', target: '192.168.1.20', identity: 'pk1'),
            MacEntry(name: 'm1-d2', target: '10.0.0.20', identity: 'pk1'),
          ]),
          ['100.70.1.2', '10.0.0.9']);
    });

    test('no identity: the display name decides, any case', () {
      expect(
          targets(const [
            MacEntry(name: 'm1-d2', target: '192.168.1.20'),
            MacEntry(name: 'M1-D2', target: '10.0.0.20'),
            MacEntry(name: 'stage', target: '10.0.0.30'),
          ]),
          ['192.168.1.20', '10.0.0.30']);
    });

    test('an address nothing is pinned for joins the machine of that name, whichever is newer', () {
      expect(
          targets(const [
            MacEntry(name: 'm1-d2', target: '100.70.1.2', identity: 'pk1'),
            MacEntry(name: 'm1-d2', target: '10.0.0.20'),
          ]),
          ['100.70.1.2']);
      expect(
          targets(const [
            MacEntry(name: 'm1-d2', target: '10.0.0.20'),
            MacEntry(name: 'm1-d2', target: '100.70.1.2', identity: 'pk1'),
            MacEntry(name: 'm1-d2', target: '192.168.1.20', identity: 'pk1'),
          ]),
          ['10.0.0.20']);
    });

    test('two machines with one name but different trust keys both stay', () {
      expect(
          targets(const [
            MacEntry(name: 'iMac', target: '10.0.0.1', identity: 'pk1'),
            MacEntry(name: 'iMac', target: '10.0.0.2', identity: 'pk2'),
          ]),
          ['10.0.0.1', '10.0.0.2']);
    });

    test('nameless entries with no identity are never treated as one machine', () {
      expect(
          targets(const [
            MacEntry(name: KitWords.unnamed, target: '10.0.0.1'),
            MacEntry(name: KitWords.unnamed, target: '10.0.0.2'),
          ]),
          ['10.0.0.1', '10.0.0.2']);
    });
  });

  // 1.9.5: every address a machine was connected to at is kept on its row, newest first.
  group('addresses on a Recent row', () {
    List<List<String>> addresses(List<MacEntry> list) => [for (final m in oneEntryPerMachine(list)) m.addresses];

    test('a merged machine keeps each address once, newest first', () {
      expect(
          addresses(const [
            MacEntry(name: 'm1-d2', target: '100.70.1.2', identity: 'pk1'),
            MacEntry(name: 'other', target: '10.0.0.9', identity: 'pk2'),
            MacEntry(name: 'm1-d2', target: '303012600', identity: 'pk1'),
            MacEntry(name: 'M1-D2', target: '192.168.1.20'),
            MacEntry(name: 'm1-d2', target: '100.70.1.2', identity: 'pk1'),
          ]),
          [
            ['100.70.1.2', '303012600', '192.168.1.20'],
            ['10.0.0.9'],
          ]);
    });

    test('a newer row with no key takes the pinned addresses that follow', () {
      expect(
          addresses(const [
            MacEntry(name: 'm1-d2', target: '10.0.0.20'),
            MacEntry(name: 'm1-d2', target: '100.70.1.2', identity: 'pk1'),
            MacEntry(name: 'm1-d2', target: '192.168.1.20', identity: 'pk1'),
          ]),
          [
            ['10.0.0.20', '100.70.1.2', '192.168.1.20']
          ]);
    });

    test('two machines share the name: an address that could be either goes on neither', () {
      expect(
          addresses(const [
            MacEntry(name: 'iMac', target: '10.0.0.1', identity: 'pk1'),
            MacEntry(name: 'iMac', target: '10.0.0.2', identity: 'pk2'),
            MacEntry(name: 'iMac', target: '10.0.0.3'),
          ]),
          [
            ['10.0.0.1'],
            ['10.0.0.2']
          ]);
    });

    test('a port is kept, a computer name is shown as it is, an ID in groups', () {
      expect(addressLine(const ['303012600', '10.0.0.5:21118', 'm1-d2.local']),
          '303 012 600  ·  10.0.0.5:21118  ·  m1-d2.local');
    });

    testWidgets('the row shows them, and typing an older one finds the machine', (tester) async {
      final list = oneEntryPerMachine(const [
        MacEntry(name: 'm1-d2', target: '100.70.1.2', identity: 'pk1'),
        MacEntry(name: 'm1-d2', target: '303012600', identity: 'pk1'),
        MacEntry(name: 'Stage Left', target: '10.0.0.9', identity: 'pk2'),
      ]);
      await tester.pumpWidget(host(home(list: list)));
      expect(find.text('100.70.1.2  ·  303 012 600'), findsOneWidget);
      expect(find.text('10.0.0.9'), findsOneWidget);
      for (final typed in ['100.70', '303012', '303 012']) {
        await tester.enterText(find.byKey(MacHome.addressKey), typed);
        await tester.pump();
        expect(find.text('m1-d2'), findsOneWidget, reason: typed);
        expect(find.text('Stage Left'), findsNothing, reason: typed);
      }
    });

    testWidgets('four addresses wrap on a narrow window, nothing overflows', (tester) async {
      tester.view.physicalSize = const Size(420, 900);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(host(home(list: oneEntryPerMachine(const [
        MacEntry(name: 'a-long-machine-name.local', target: '100.127.101.102', identity: 'pk1'),
        MacEntry(name: 'a-long-machine-name.local', target: '192.168.100.120', identity: 'pk1'),
        MacEntry(name: 'a-long-machine-name.local', target: '303012600', identity: 'pk1'),
        MacEntry(name: 'a-long-machine-name.local', target: 'a-long-machine-name.local', identity: 'pk1'),
      ]))));
      expect(tester.takeException(), isNull);
      expect(find.textContaining('303 012 600'), findsOneWidget);
    });
  });

  testWidgets('Used before shows a machine once; its row dials the newest address, an older one can be typed',
      (tester) async {
    final got = <String>[];
    await tester.pumpWidget(host(MacHome(
        macs: oneEntryPerMachine(const [
          MacEntry(name: 'm1-d2', target: '100.70.1.2', identity: 'pk1'),
          MacEntry(name: 'm1-d2', target: '192.168.1.20', identity: 'pk1'),
        ]),
        onConnect: got.add)));
    expect(find.text('m1-d2'), findsOneWidget);
    await tester.tap(find.text('m1-d2'));
    expect(got, ['100.70.1.2']);
    await tester.enterText(find.byKey(MacHome.addressKey), '192.168.1.20');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    expect(got, ['100.70.1.2', '192.168.1.20']);
  });

  testWidgets('Home leads with a name, never the word IP', (tester) async {
    await tester.pumpWidget(host(home(list: const [])));
    final hint = tester.widget<TextField>(find.byKey(MacHome.addressKey)).decoration?.hintText;
    expect(hint, 'Name or Machine ID, like 123 456 789');
    final words = [hint ?? '', for (final t in tester.widgetList<Text>(find.byType(Text))) t.data ?? ''];
    expect(words.where(RegExp(r'\bIP\b').hasMatch), isEmpty);
  });

  testWidgets('Macs used before sit under their own heading', (tester) async {
    await tester.pumpWidget(host(MacHome(
        macs: macs, lan: lan, onConnect: (_) {})));
    expect(find.text('On this network'), findsOneWidget);
    expect(find.text('Recent'), findsOneWidget);
  });

  testWidgets('notices from the page show above the Address box', (tester) async {
    await tester.pumpWidget(host(MacHome(
        macs: macs, onConnect: (_) {}, notices: const [Text('Update ready')])));
    expect(find.text('Update ready'), findsOneWidget);
  });

  MacHome lanHome({void Function(String)? onConnect, VoidCallback? discover}) => MacHome(
      macs: const [], lan: lan, onConnect: onConnect ?? (_) {}, discover: discover);

  testWidgets('Macs on this network show by name and IP; clicking one connects to its IP', (tester) async {
    final got = <String>[];
    await tester.pumpWidget(host(lanHome(onConnect: got.add)));
    expect(find.text('On this network'), findsOneWidget);
    expect(find.text('edit-bay-2'), findsOneWidget);
    expect(find.text('192.168.1.20'), findsOneWidget);
    await tester.tap(find.text('stage-left'));
    expect(got, ['10.0.4.7']);
  });

  testWidgets('search narrows Macs on this network by name or IP prefix', (tester) async {
    await tester.pumpWidget(host(lanHome()));
    await tester.enterText(find.byKey(MacHome.addressKey), 'STAGE');
    await tester.pump();
    expect(find.text('stage-left'), findsOneWidget);
    expect(find.text('edit-bay-2'), findsNothing);
    await tester.enterText(find.byKey(MacHome.addressKey), '192.168');
    await tester.pump();
    expect(find.text('edit-bay-2'), findsOneWidget);
    expect(find.text('stage-left'), findsNothing);
  });

  testWidgets('a typed IP that is not in the list still offers Connect', (tester) async {
    final got = <String>[];
    await tester.pumpWidget(host(lanHome(onConnect: got.add)));
    await tester.enterText(find.byKey(MacHome.addressKey), '192.168.1.99');
    await tester.pump();
    await tester.tap(find.text('Connect to 192.168.1.99'));
    expect(got, ['192.168.1.99']);
    await tester.enterText(find.byKey(MacHome.addressKey), '192.168.1.20');
    await tester.pump();
    expect(find.textContaining('Connect to 192'), findsNothing);
  });

  testWidgets('typing the name of a Mac on this network and pressing Return connects to its IP', (tester) async {
    final got = <String>[];
    await tester.pumpWidget(host(MacHome(
        macs: const [MacEntry(name: 'stage-left', target: '987654321')],
        lan: lan,
        onConnect: got.add)));
    await tester.enterText(find.byKey(MacHome.addressKey), 'Edit-Bay-2');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    // On this network wins over a recent with the same name.
    await tester.enterText(find.byKey(MacHome.addressKey), 'STAGE-LEFT ');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    expect(got, ['192.168.1.20', '10.0.4.7']);
  });

  testWidgets('Home asks for LAN Discovery on open and again every cycle', (tester) async {
    var calls = 0;
    await tester.pumpWidget(host(lanHome(discover: () => calls++)));
    expect(calls, 1);
    await tester.pump(MacHome.discoverEvery);
    expect(calls, 2);
  });

  // boring-remote (v1.7 t29): Transfer files from Home. The row is control; the button is transfer-only.
  group('Transfer files', () {
    late List<String> control, transfer;
    setUp(() {
      control = [];
      transfer = [];
    });
    MacHome both() => MacHome(
        macs: const [MacEntry(name: 'Edit Bay 2', target: '123456789')],
        lan: const [LanMac(name: 'stage-left', ip: '10.0.4.7')],
        onConnect: control.add,
        onTransferFiles: transfer.add);
    Finder onRow(String name) => find.descendant(
        of: find.ancestor(of: find.text(name), matching: find.byType(ListTile)), matching: find.text('Transfer files'));

    testWidgets('each machine in both lists has a visible button; it opens transfer, not control', (tester) async {
      await tester.pumpWidget(host(both()));
      expect(find.text('Transfer files'), findsNWidgets(2));
      await tester.tap(onRow('stage-left'));
      await tester.tap(onRow('Edit Bay 2'));
      expect(transfer, ['10.0.4.7', '123456789']);
      expect(control, isEmpty);
    });

    testWidgets('every row and the box say Connect, and it connects', (tester) async {
      await tester.pumpWidget(host(both()));
      expect(find.text('Connect'), findsNWidgets(2));
      await tester.tap(find.text('Connect').first);
      expect(control, ['10.0.4.7']);
      await tester.enterText(find.byKey(MacHome.addressKey), '192.168.1.40');
      await tester.pump();
      await tester.tap(find.widgetWithText(FilledButton, 'Connect'));
      expect(control, ['10.0.4.7', '192.168.1.40']);
      expect(transfer, isEmpty);
    });

    testWidgets('clicking the row still means control', (tester) async {
      await tester.pumpWidget(host(both()));
      await tester.tap(find.text('stage-left'));
      await tester.tap(find.text('Edit Bay 2'));
      expect(control, ['10.0.4.7', '123456789']);
      expect(transfer, isEmpty);
    });

    testWidgets('the row button is reachable by keyboard: Tab to it, Return opens transfer', (tester) async {
      await tester.pumpWidget(host(both()));
      await tester.pump();
      await tester.sendKeyEvent(LogicalKeyboardKey.tab); // first row
      await tester.pump();
      await tester.sendKeyEvent(LogicalKeyboardKey.tab); // its button
      await tester.pump();
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pump();
      expect(transfer, ['10.0.4.7']);
      expect(control, isEmpty);
    }, variant: TargetPlatformVariant.only(TargetPlatform.macOS));

    testWidgets('keyboard focus on the button is visible: a dark border', (tester) async {
      await tester.pumpWidget(host(both()));
      await tester.pump();
      BorderSide side() {
        final material = tester.widget<Material>(
            find.descendant(of: find.widgetWithText(TextButton, 'Transfer files').first, matching: find.byType(Material)).first);
        return (material.shape! as OutlinedBorder).side;
      }

      expect(side(), BorderSide.none);
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pump();
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pumpAndSettle();
      expect(side().color, Kit.paper);
    }, variant: TargetPlatformVariant.only(TargetPlatform.macOS));

    testWidgets('the address box offers it once something is typed: the same target Return would dial',
        (tester) async {
      await tester.pumpWidget(host(both()));
      final box = find.byKey(MacHome.addressKey);
      final button = find.byKey(MacHome.addressTransferKey);
      expect(button, findsNothing);
      for (final (typed, target) in [
        (' 192.168.1.40 ', '192.168.1.40'), // an IP
        ('m1-d2.tailnet.ts.net', 'm1-d2.tailnet.ts.net'), // a name nothing lists
        ('STAGE-LEFT', '10.0.4.7'), // a machine on this network: its IP
        ('edit bay 2', '123456789'), // a machine used before
      ]) {
        await tester.enterText(box, typed);
        await tester.pump();
        expect(find.descendant(of: button, matching: find.text('Transfer files')), findsOneWidget);
        await tester.tap(button);
        await tester.testTextInput.receiveAction(TextInputAction.done);
        expect(transfer.last, target);
        expect(control.last, target);
      }
      expect(transfer.length, 4);
      expect(control.length, 4);
      await tester.enterText(box, '   ');
      await tester.pump();
      expect(button, findsNothing);
    });

    testWidgets('the address box button is the next Tab stop after the box', (tester) async {
      await tester.pumpWidget(host(both()));
      await tester.pump();
      await tester.enterText(find.byKey(MacHome.addressKey), '192.168.1.40');
      await tester.pump();
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pump();
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pump();
      expect(transfer, ['192.168.1.40']);
      expect(control, isEmpty);
    }, variant: TargetPlatformVariant.only(TargetPlatform.macOS));

    testWidgets('a long machine name still leaves the button whole on a narrow window', (tester) async {
      tester.view.physicalSize = const Size(420, 700);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(host(MacHome(
          macs: const [MacEntry(name: 'The long-named edit bay computer upstairs by the loading dock', target: 'a')],
          onConnect: control.add,
          onTransferFiles: transfer.add)));
      expect(tester.takeException(), isNull);
      expect(find.text('Connect'), findsOneWidget);
      expect(tester.getRect(find.text('Connect')).right, lessThanOrEqualTo(420));
      await tester.ensureVisible(find.byTooltip('Transfer files'));
      await tester.tap(find.byTooltip('Transfer files'));
      expect(transfer, ['a']);
      await tester.enterText(find.byKey(MacHome.addressKey), 'stage');
      await tester.pump();
      expect(tester.takeException(), isNull, reason: 'both actions fit in the box too');
    });

    testWidgets('a big window keeps Connect near the name', (tester) async {
      tester.view.physicalSize = const Size(1400, 900);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(host(both()));
      expect(tester.getRect(find.text('Connect').first).right, lessThanOrEqualTo(32 + 720));
    });

    testWidgets('with no transfer callback Home shows no button (a page that has not wired it)', (tester) async {
      await tester.pumpWidget(host(home()));
      expect(find.text('Transfer files'), findsNothing);
    });
  });

  // 1.8 (ADR 0005): the Machine ID is what another computer types to reach this one from anywhere.
  testWidgets('a typed Machine ID is dialled as one, spaces or not', (tester) async {
    final got = <String>[];
    await tester.pumpWidget(host(MacHome(macs: const [], onConnect: got.add)));
    await tester.enterText(find.byKey(MacHome.addressKey), '123 456 789');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    expect(got, ['123456789']);
  });

  testWidgets('the background service down: one Start it button, and it goes once it runs', (tester) async {
    var starts = 0;
    await tester.pumpWidget(hostAny(ServiceDownNotice(isDown: () async => true, start: () async {
      starts++;
      return true;
    })));
    await tester.pump();
    expect(find.text(serviceCopy['down']!), findsOneWidget);
    await tester.tap(find.byKey(ServiceDownNotice.startKey));
    await tester.pump();
    await tester.pump();
    expect(starts, 1);
    expect(find.text(serviceCopy['down']!), findsNothing);
  });

  testWidgets('the background service: a service that stops while Home is open shows Start it', (tester) async {
    var down = false;
    await tester.pumpWidget(hostAny(ServiceDownNotice(
        isDown: () async => down, start: () async => true, recheckEvery: const Duration(seconds: 10))));
    await tester.pump();
    expect(find.text(serviceCopy['down']!), findsNothing);
    down = true;
    await tester.pump(const Duration(seconds: 11));
    await tester.pump();
    expect(find.byKey(ServiceDownNotice.startKey), findsOneWidget);
  });

  testWidgets('the background service: says so when Start it didn\'t work, and shows nothing when it runs', (tester) async {
    await tester.pumpWidget(hostAny(ServiceDownNotice(isDown: () async => true, start: () async => false)));
    await tester.pump();
    await tester.tap(find.byKey(ServiceDownNotice.startKey));
    await tester.pump();
    await tester.pump();
    expect(find.text(serviceCopy['failed']!), findsOneWidget);
    expect(find.byKey(ServiceDownNotice.startKey), findsOneWidget, reason: 'it can be tried again');
    await tester.pumpWidget(hostAny(ServiceDownNotice(key: const ValueKey('up'), isDown: () async => false, start: () async => true)));
    await tester.pump();
    expect(find.text(serviceCopy['down']!), findsNothing);
  });

  testWidgets('a Machine ID conflict on the servers is said in plain words', (tester) async {
    await tester.pumpWidget(host(MacHome(
        macs: const [], onConnect: (_) {}, notices: const [MachineIdConflictNotice()])));
    expect(find.text(machineIdConflictWords), findsOneWidget);
  });
}
