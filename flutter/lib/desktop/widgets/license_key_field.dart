import 'package:flutter/material.dart';

/// Local option the key lives in (written by src/license_key_run.rs).
const String kBoringLicenseKeyOption = 'boring-license-key';

/// 1.9.3: a key the way the store keeps it, however it was typed or pasted. Boring Labs keys are
/// BLL-XXXX-XXXX-XXXX in Crockford base32 (boring-store-fulfillment generateLicenseKey): capitals, so
/// lowercase is raised; no I, L, O or U, so those look-alikes become 1 and 0; dashes, spaces and
/// anything around the key are dropped, and BLL is added when only the 12 letters were typed. Anything
/// else (another product's key) comes back trimmed, as typed.
String normalizeLicenseKey(String typed) {
  final up = typed.toUpperCase();
  String? body;
  final m = RegExp(r'B\W*L\W*L((?:[\W_]*[0-9A-Z]){12})(?![0-9A-Z])').firstMatch(up);
  if (m != null) {
    body = m.group(1)!;
  } else {
    final bare = up.replaceAll(RegExp(r'[^0-9A-Z]'), '');
    if (bare.length == 12) body = bare;
  }
  if (body == null) return typed.trim();
  final c = body.replaceAll(RegExp(r'[^0-9A-Z]'), '').replaceAll('O', '0').replaceAll(RegExp('[IL]'), '1');
  return 'BLL-${c.substring(0, 4)}-${c.substring(4, 8)}-${c.substring(8)}';
}

/// Status word from the Rust bridge `mainSetLicenseKey` → what the buyer reads.
/// "network" and "busy" say the key's state is not known; they never call it invalid.
const Map<String, String> kLicenseKeyStatusText = {
  'valid': "Key's good.",
  'revoked': 'This key has been revoked.',
  'refunded': "This key was refunded, so it can't update.",
  'unknown': "We don't recognize that key. Check it against your purchase email.",
  'busy': 'Too many checks. Try again in an hour.',
  'network': "Couldn't reach the store. Your key's saved. Check your connection and try again.",
  'none': 'No key saved.',
};

/// Settings field: paste the License key once, press Check. [setKey] wraps the
/// bridge (stores the key, then asks fulfillment); injected so tests need no bridge.
class LicenseKeyField extends StatefulWidget {
  final String initialKey;
  final Future<String> Function(String) setKey;

  const LicenseKeyField({super.key, required this.initialKey, required this.setKey});

  @override
  State<LicenseKeyField> createState() => _LicenseKeyFieldState();
}

class _LicenseKeyFieldState extends State<LicenseKeyField> {
  late final TextEditingController _c = TextEditingController(text: widget.initialKey);
  String? _status;
  bool _busy = false;

  Future<void> _check() async {
    final key = normalizeLicenseKey(_c.text);
    setState(() {
      _busy = true;
      _c.text = key; // 1.9.3: show the key as it was saved
    });
    String s;
    try {
      s = await widget.setKey(key);
    } catch (_) {
      s = 'network';
    }
    if (mounted) setState(() {
      _busy = false;
      _status = s;
    });
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final status = _busy ? 'Checking…' : kLicenseKeyStatusText[_status];
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(children: [
        Expanded(
          child: TextField(
            controller: _c,
            decoration: const InputDecoration(labelText: 'License key'),
          ),
        ),
        TextButton(onPressed: _busy ? null : _check, child: const Text('Check')),
      ]),
      if (status != null) Text(status, style: const TextStyle(fontSize: 14)),
    ]);
  }
}
