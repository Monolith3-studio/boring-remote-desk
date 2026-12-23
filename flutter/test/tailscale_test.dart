// The backup way in (ADR 0004): this computer's Tailscale address, from Settings > Advanced (1.9.2).
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_hbb/desktop/kit/kit.dart';
import 'package:flutter_hbb/desktop/kit/tailscale.dart';

/// Opened from a page in the upstream theme, as Settings' context is.
Future<void> open(WidgetTester tester, Future<String?> Function() address) async {
  await tester.pumpWidget(MaterialApp(
      theme: ThemeData.dark(),
      home: Scaffold(
          body: Builder(
              builder: (context) => TextButton(
                  onPressed: () => showTailscaleSheet(context, address: address), child: const Text('open'))))));
  await tester.tap(find.text('open'));
  await tester.pumpAndSettle();
}

void main() {
  tearDown(KitWords.mac);

  test("this computer's Tailscale address: 100.64.0.0/10 first, else fd7a:115c:a1e0::/48, else none", () {
    InternetAddress a(String s) => InternetAddress(s);
    expect(tailscaleAddressIn([a('192.168.1.20'), a('fd7a:115c:a1e0::5'), a('100.101.102.103')]),
        '100.101.102.103');
    expect(tailscaleAddressIn([a('192.168.1.20'), a('fd7a:115c:a1e0:ab12::5')]), 'fd7a:115c:a1e0:ab12::5');
    expect(tailscaleAddressIn([a('100.64.0.1')]), '100.64.0.1');
    expect(tailscaleAddressIn([a('100.127.255.254')]), '100.127.255.254');
    for (final no in ['100.63.255.255', '100.128.0.1', '10.0.0.1', 'fd7a:115c:a1e1::1', 'fe80::1']) {
      expect(tailscaleAddressIn([a(no)]), isNull, reason: no);
    }
  });

  testWidgets('with Tailscale here: the address to type on the other computer', (tester) async {
    await open(tester, () async => '100.101.102.103');
    expect(find.text(TailscaleSheet.title), findsOneWidget);
    expect(find.text(TailscaleSheet.intro), findsOneWidget);
    expect(find.text('From another network, type this on the other computer:'), findsOneWidget);
    expect(find.text('100.101.102.103'), findsOneWidget);
    expect(Theme.of(tester.element(find.text(TailscaleSheet.title))).brightness, Brightness.light);
  });

  testWidgets('no Tailscale here: says what to do, then Check again finds it', (tester) async {
    String? address;
    await open(tester, () async => address);
    expect(find.textContaining('To reach this Mac from another network, both computers need Tailscale.'), findsOneWidget);
    expect(find.textContaining('sign in with the same account'), findsOneWidget);
    address = '100.70.1.2';
    await tester.ensureVisible(find.text('Check again'));
    await tester.tap(find.text('Check again'));
    await tester.pumpAndSettle();
    expect(find.text('100.70.1.2'), findsOneWidget);
  });

  testWidgets('Windows says this computer', (tester) async {
    KitWords.windows();
    await open(tester, () async => null);
    expect(find.textContaining('To reach this computer from another network'), findsOneWidget);
  });
}
