import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'kit.dart';

/// The backup way in from another network is Tailscale (ADR 0004); the Machine ID is the first. This computer's Tailscale address
/// is what the other computer types on Home; same ranges as rebrand.TAILNET.
bool isTailscaleAddress(InternetAddress a) {
  final b = a.rawAddress;
  if (a.type == InternetAddressType.IPv4) return b[0] == 100 && (b[1] & 0xc0) == 64; // 100.64.0.0/10
  return a.type == InternetAddressType.IPv6 &&
      b[0] == 0xfd && b[1] == 0x7a && b[2] == 0x11 && b[3] == 0x5c && b[4] == 0xa1 && b[5] == 0xe0; // fd7a:115c:a1e0::/48
}

/// The address to give out: IPv4 first (shorter to type), else IPv6, else null.
String? tailscaleAddressIn(Iterable<InternetAddress> addresses) {
  final ts = addresses.where(isTailscaleAddress).toList();
  if (ts.isEmpty) return null;
  final v4 = ts.where((a) => a.type == InternetAddressType.IPv4);
  return (v4.isNotEmpty ? v4.first : ts.first).address;
}

/// This computer's Tailscale address, read from its network interfaces; null when Tailscale is not up.
Future<String?> thisTailscaleAddress() async {
  try {
    final interfaces = await NetworkInterface.list(includeLoopback: false, type: InternetAddressType.any);
    return tailscaleAddressIn(interfaces.expand((i) => i.addresses));
  } catch (_) {
    return null;
  }
}

/// Opens the Tailscale steps (1.9.2: from Settings > Advanced; Home no longer has them).
void showTailscaleSheet(BuildContext context, {Future<String?> Function() address = thisTailscaleAddress}) =>
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: Kit.panel,
      builder: (_) => Theme(data: Kit.theme(), child: TailscaleSheet(address: address)),
    );

/// What to type on the other computer when both have Tailscale; with none here, how to get it.
class TailscaleSheet extends StatefulWidget {
  static const title = 'Connect with Tailscale';
  static const intro = 'The Machine ID on Home already works from anywhere. This is a backup.';

  final Future<String?> Function() address;
  const TailscaleSheet({super.key, required this.address});

  @override
  State<TailscaleSheet> createState() => _TailscaleSheetState();
}

class _TailscaleSheetState extends State<TailscaleSheet> {
  late Future<String?> _address = widget.address();
  bool _copied = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final one = KitWords.one; // this machine; the other end is a computer (t26)
    return SingleChildScrollView(
      padding: const EdgeInsets.all(Kit.s6),
      child: FutureBuilder<String?>(
        future: _address,
        builder: (context, snap) {
          final address = snap.data;
          return Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(TailscaleSheet.title, style: t.titleLarge),
              const SizedBox(height: Kit.s2),
              Text(TailscaleSheet.intro, style: t.bodySmall),
              const SizedBox(height: Kit.s4),
              if (snap.connectionState != ConnectionState.done)
                Text('Checking…', style: t.bodySmall)
              else if (address != null) ...[
                const Text('From another network, type this on the other computer:'),
                const SizedBox(height: Kit.s3),
                Row(children: [
                  Flexible(child: SelectableText(address, style: t.headlineSmall)),
                  const SizedBox(width: Kit.s4),
                  OutlinedButton(
                    onPressed: () async {
                      await Clipboard.setData(ClipboardData(text: address));
                      if (mounted) setState(() => _copied = true);
                    },
                    child: Text(_copied ? 'Copied' : 'Copy'),
                  ),
                ]),
                const SizedBox(height: Kit.s3),
                Text('It works while Tailscale is open on both computers. '
                    'Tailscale is a free app that links your computers over the internet.',
                    style: t.bodySmall),
              ] else ...[
                Text('To reach this $one from another network, both computers need Tailscale. '
                    'Tailscale is a free app that links your computers over the internet.'),
                const SizedBox(height: Kit.s3),
                Text('1. Get Tailscale from tailscale.com. Install it on this $one and on the other one.'),
                const SizedBox(height: Kit.s2),
                const Text('2. Open Tailscale on both and sign in with the same account.'),
                const SizedBox(height: Kit.s2),
                const Text("3. Click Check again. You'll see what to type on the other computer."),
                const SizedBox(height: Kit.s3),
                OutlinedButton(
                  onPressed: () => setState(() {
                    _address = widget.address();
                  }),
                  child: const Text('Check again'),
                ),
              ],
            ],
          );
        },
      ),
    );
  }
}
