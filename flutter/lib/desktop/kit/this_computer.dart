import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'kit.dart';

/// What src/shown_password.rs answers: "ok:<password>", or one of the two below.
const kShownOk = 'ok:';
const kShownSession = 'session'; // a remote session is open: never on screen while someone is in
const kShownNone = 'none'; // set before 1.9.2, or changed some other way: only its hash is left

/// Every word the card shows, in one place, for review (humanizer).
const thisComputerCopy = <String, String>{
  'id': 'Machine ID',
  'id.help': 'On your other computer, type the Machine ID, then the password.',
  'ready': 'Ready',
  'checking': 'Checking…',
  'offline': 'Not reachable right now',
  'password': 'Password',
  'show': 'Show password',
  'hide': 'Hide password',
  'copy': 'Copy',
  'copied': 'Copied',
  'unset': 'Not set yet',
  'set': 'Set a password',
  'change': 'Change password',
  'session': 'Hidden while another computer is connected.',
  'none': "This password can't be shown. Change it once and you'll see it here.",
};

/// 1.9.2: Home's card for this computer: the Machine ID in big type, and the password as dots until
/// the eye is clicked. Shown, it hides again by itself, and at once if another computer connects.
/// Bridge-free.
class ThisComputerCard extends StatefulWidget {
  static const eyeKey = Key('this-computer-eye');
  static const idCopyKey = Key('this-computer-copy-id');
  static const passwordCopyKey = Key('this-computer-copy-password');
  static const dots = '••••••••';

  final String name;
  final Future<String> Function() machineId;

  /// The Hosted servers have this computer right now.
  final Future<bool> Function() reachable;
  final bool Function() passwordSet;

  /// Asks for the password: see [kShownOk].
  final Future<String> Function() showPassword;

  /// Opens the place a password is set (Settings). Null hides the button (Setup).
  final VoidCallback? onSetPassword;
  final Duration recheckEvery, hideAfter, watchEvery;

  const ThisComputerCard({
    super.key,
    required this.name,
    required this.machineId,
    required this.reachable,
    required this.passwordSet,
    required this.showPassword,
    this.onSetPassword,
    this.recheckEvery = const Duration(seconds: 10),
    this.hideAfter = const Duration(seconds: 30),
    this.watchEvery = const Duration(seconds: 2),
  });

  @override
  State<ThisComputerCard> createState() => _ThisComputerCardState();
}

class _ThisComputerCardState extends State<ThisComputerCard> {
  String _id = '', _shown = '';
  String? _note, _copied;
  bool? _reachable;
  bool _asking = false;
  Timer? _again, _hide, _watch, _clear;

  @override
  void initState() {
    super.initState();
    _look();
    _again = Timer.periodic(widget.recheckEvery, (_) => _look());
  }

  @override
  void dispose() {
    for (final t in [_again, _hide, _watch, _clear]) {
      t?.cancel();
    }
    super.dispose();
  }

  Future<void> _look() async {
    final id = await widget.machineId().catchError((_) => '');
    final up = await widget.reachable().catchError((_) => false);
    if (mounted) {
      setState(() {
        _id = id;
        _reachable = up;
      });
    }
  }

  void _conceal([String? note]) {
    _hide?.cancel();
    _watch?.cancel();
    if (mounted) {
      setState(() {
        _shown = '';
        _note = note;
      });
    }
  }

  /// The password, or '' with the reason on the card.
  Future<String> _ask() async {
    if (_asking) return '';
    _asking = true;
    final got = await widget.showPassword().catchError((_) => kShownNone);
    _asking = false;
    if (got.startsWith(kShownOk)) return got.substring(kShownOk.length);
    _conceal(got);
    return '';
  }

  Future<void> _reveal() async {
    if (_shown.isNotEmpty) return _conceal();
    final pass = await _ask();
    if (!mounted || pass.isEmpty) return;
    setState(() {
      _shown = pass;
      _note = null;
    });
    _hide = Timer(widget.hideAfter, _conceal);
    _watch = Timer.periodic(widget.watchEvery, (_) => _ask());
  }

  Future<void> _copy(String what, String text) async {
    await Clipboard.setData(ClipboardData(text: text));
    if (mounted) setState(() => _copied = what);
  }

  /// Copies it without showing it, then takes it off the clipboard after a minute.
  Future<void> _copyPassword() async {
    final pass = _shown.isNotEmpty ? _shown : await _ask();
    if (pass.isEmpty) return;
    await _copy('password', pass);
    _clear?.cancel();
    _clear = Timer(const Duration(seconds: 60), () async {
      if ((await Clipboard.getData(Clipboard.kTextPlain))?.text == pass) {
        await Clipboard.setData(const ClipboardData(text: ''));
      }
    });
  }

  Widget _copyButton(Key key, String what, VoidCallback onPressed) => TextButton.icon(
        key: key,
        onPressed: onPressed,
        icon: Icon(_copied == what ? Icons.check : Icons.copy, size: 18),
        label: Text(thisComputerCopy[_copied == what ? 'copied' : 'copy']!),
      );

  /// The label beside its value, or above it on a narrow window, so a Machine ID stays on one line.
  Widget _line(TextTheme t, String label, List<Widget> rest) => LayoutBuilder(builder: (_, box) {
        final name = Text(thisComputerCopy[label]!, style: t.bodyMedium?.copyWith(color: Kit.muted));
        return box.maxWidth < 520
            ? Column(crossAxisAlignment: CrossAxisAlignment.start, children: [name, Row(children: rest)])
            : Row(children: [SizedBox(width: 104, child: name), ...rest]);
      });

  /// One width for both values, so showing the password never moves the eye from under the pointer.
  Widget _value(Widget child) => Flexible(
      child: SizedBox(width: 300, child: child));

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final w = thisComputerCopy;
    final big = t.headlineMedium?.copyWith(
        fontSize: 36, height: 1.2, fontWeight: FontWeight.w400, fontFeatures: const [FontFeature.tabularFigures()]);
    final isSet = widget.passwordSet();
    final status = _reachable == null ? 'checking' : (_reachable! ? 'ready' : 'offline');
    return Container(
      padding: const EdgeInsets.all(Kit.s5),
      decoration: BoxDecoration(
        color: Kit.panel,
        borderRadius: BorderRadius.circular(Kit.radius),
        border: Border.all(color: Kit.line),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [
          Expanded(child: Text(widget.name, style: t.titleMedium, overflow: TextOverflow.ellipsis)),
          Icon(_reachable == true ? Icons.check_circle : Icons.circle_outlined,
              size: 18, color: _reachable == true ? Kit.ok : Kit.muted),
          const SizedBox(width: Kit.s2),
          Text(w[status]!),
        ]),
        const SizedBox(height: Kit.s4),
        _line(t, 'id', [
          _value(FittedBox(
              fit: BoxFit.scaleDown,
              alignment: Alignment.centerLeft,
              child: SelectableText(_id.isEmpty ? '…' : machineIdGroups(_id), maxLines: 1, style: big))),
          if (_id.isNotEmpty) _copyButton(ThisComputerCard.idCopyKey, 'id', () => _copy('id', _id)),
        ]),
        const SizedBox(height: Kit.s2),
        _line(t, 'password', [
          if (!isSet) ...[
            Text(w['unset']!),
            if (widget.onSetPassword != null) ...[
              const SizedBox(width: Kit.s3),
              FilledButton(onPressed: widget.onSetPassword, child: Text(w['set']!)),
            ],
          ] else ...[
            _value(_shown.isEmpty
                ? Text(ThisComputerCard.dots, style: t.titleLarge, semanticsLabel: 'Password hidden')
                : SelectableText(_shown, style: t.titleLarge?.copyWith(fontFamily: 'monospace'))),
            _copyButton(ThisComputerCard.passwordCopyKey, 'password', _copyPassword),
            const SizedBox(width: Kit.s1),
            IconButton(
              key: ThisComputerCard.eyeKey,
              tooltip: w[_shown.isEmpty ? 'show' : 'hide'],
              icon: Icon(_shown.isEmpty ? Icons.visibility : Icons.visibility_off),
              onPressed: _reveal,
            ),
          ],
        ]),
        const SizedBox(height: Kit.s3),
        if (isSet && _note != null) ...[
          Text(w[_note == kShownSession ? 'session' : 'none']!),
          if (_note != kShownSession && widget.onSetPassword != null) ...[
            const SizedBox(height: Kit.s2),
            OutlinedButton(onPressed: widget.onSetPassword, child: Text(w['change']!)),
          ],
        ] else
          Text(w['id.help']!, style: t.bodySmall),
      ]),
    );
  }
}

/// 1.8: a Machine ID shown in groups of three, as people read it out.
String machineIdGroups(String id) {
  final b = StringBuffer();
  for (var i = 0; i < id.length; i++) {
    if (i > 0 && (id.length - i) % 3 == 0) b.write(' ');
    b.write(id[i]);
  }
  return b.toString();
}

/// 1.9.2: the way into Settings at the top of the window: a big gear with its name beside it.
class SettingsButton extends StatelessWidget {
  final VoidCallback onTap;
  final Color? color;
  const SettingsButton({super.key, required this.onTap, this.color});

  @override
  Widget build(BuildContext context) => InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(6),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: Kit.s3),
          child: Row(mainAxisSize: MainAxisSize.min, children: [
            Icon(Icons.settings, size: 22, color: color),
            const SizedBox(width: 6),
            Text('Settings', style: TextStyle(fontSize: 14, letterSpacing: 0, fontWeight: FontWeight.w600, color: color)),
          ]),
        ),
      );
}
