import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'kit.dart';

/// Server option: "Y" while this computer's Unattended Password is one Boring Remote made
/// (src/password_lock.rs GENERATED_OPTION). 1.8.1: a record only. A typed password counts the
/// same, and every computer is on the Hosted servers from first launch.
const kBoringPasswordGenerated = 'boring-password-generated';

/// Every word the password panel shows, in one place, for review (humanizer).
const passwordCopy = <String, String>{
  'choose': 'Boring Remote can make a strong one for you.',
  'own': 'Type my own',
  'generate.instead': 'Make one for me instead',
  'typed.label': 'Password',
  'typed.hint': 'At least 8 characters, with a letter and a number',
  'show': 'Show',
  'hide': 'Hide',
  'save': 'Save password',
  'generate': 'Make a password for me',
  'change': 'Change password',
  'confirm.title': 'Replace the password?',
  'confirm.body': 'Your other computers will need the new one.',
  'confirm.trusted': 'Also remove every computer from the Trusted list',
  'confirm.trusted.why': 'Then someone here has to click Allow before each one can connect again.',
  'confirm.replace': 'Replace password',
  'confirm.cancel': 'Cancel',
  'shown.title': 'Your new password',
  'shown.body': "Type this on your other computer to connect. You can see it again on the Home screen.",
  'copy': 'Copy',
  'copied': 'Copied. You have a minute to paste it.',
  'saved.button': 'Got it',
  'saved': 'Password saved.',
  'failed': "Couldn't set the password. If someone is connected to this computer, "
      'try again after they disconnect.',
};

/// The Unattended Password (1.8 ticket 05, 1.8.1 owner decision 2): type your own, or Boring Remote
/// makes one (words and a number from the OS's random source) and shows it here with Copy. The service
/// keeps only its salted hash; 1.9.2 keeps a copy for Home's eye in this person's own secure storage
/// (src/shown_password.rs). A typed one has to
/// pass the service's rules (8+ characters, a letter and a digit, not trivially weak, not the
/// Machine ID); [setTyped] returns what to tell the person when it doesn't. Replacing one asks
/// first, and can remove every Trusted Controller with it.
/// Bridge-free: [generate] asks the service to set a new one and returns it, or '' if it said no.
class UnattendedPasswordPanel extends StatefulWidget {
  /// "Make a password for me".
  static const makeKey = Key('password-make');
  static const ownKey = Key('password-own');
  static const shownKey = Key('password-shown');
  static const typedKey = Key('password-typed');
  static const saveKey = Key('password-save');
  static const changeKey = Key('password-change');

  /// A password is set now (made here or typed).
  final bool passwordSet;

  final Future<String> Function() generate;

  /// Sets a typed password: '' once the service took it, otherwise what to tell the person.
  final Future<String> Function(String password) setTyped;

  /// Replace's "Also remove every Trusted Controller"; null hides the choice.
  final Future<void> Function()? removeTrusted;

  /// After "I've saved it", or a typed password the service took.
  final VoidCallback? onSaved;

  final Future<void> Function(String text) copyText;
  final Future<String?> Function() readClipboard;

  const UnattendedPasswordPanel({
    super.key,
    required this.passwordSet,
    required this.generate,
    required this.setTyped,
    this.removeTrusted,
    this.onSaved,
    this.copyText = _copy,
    this.readClipboard = _paste,
  });

  static Future<void> _copy(String text) => Clipboard.setData(ClipboardData(text: text));
  static Future<String?> _paste() async => (await Clipboard.getData(Clipboard.kTextPlain))?.text;

  @override
  State<UnattendedPasswordPanel> createState() => _UnattendedPasswordPanelState();
}

enum _Step { idle, confirm, choose, shown, saved }

class _UnattendedPasswordPanelState extends State<UnattendedPasswordPanel> {
  late _Step _step = widget.passwordSet ? _Step.idle : _Step.choose;
  String _password = '';
  bool _removeTrusted = false, _copied = false, _busy = false, _visible = false, _own = false;
  String? _error;
  Timer? _clear;
  final _typed = TextEditingController();

  @override
  void didUpdateWidget(UnattendedPasswordPanel old) {
    super.didUpdateWidget(old);
    // A password set or removed elsewhere: the resting view follows it (never mid-choice or mid-show).
    if (old.passwordSet != widget.passwordSet && (_step == _Step.idle || _step == _Step.choose) && !_busy) {
      _step = widget.passwordSet ? _Step.idle : _Step.choose;
    }
  }

  @override
  void dispose() {
    _clear?.cancel();
    _typed.dispose();
    super.dispose();
  }

  void _start() => setState(() {
        _busy = true;
        _error = null;
      });

  Future<void> _afterSet() async {
    if (_removeTrusted) await widget.removeTrusted?.call();
  }

  Future<void> _make() async {
    _start();
    final pass = await widget.generate();
    if (!mounted) return;
    if (pass.isEmpty) {
      setState(() {
        _busy = false;
        _error = passwordCopy['failed'];
      });
      return;
    }
    await _afterSet();
    if (!mounted) return;
    _typed.clear();
    setState(() {
      _busy = false;
      _password = pass;
      _copied = false;
      _step = _Step.shown;
    });
  }

  Future<void> _save() async {
    final pass = _typed.text;
    _start();
    final why = await widget.setTyped(pass);
    if (!mounted) return;
    if (why.isNotEmpty) {
      setState(() {
        _busy = false;
        _error = why;
      });
      return;
    }
    await _afterSet();
    if (!mounted) return;
    _typed.clear();
    setState(() {
      _busy = false;
      _step = _Step.saved;
    });
    widget.onSaved?.call();
  }

  /// Copies it, then empties the clipboard after a minute if it still holds it.
  Future<void> _copyIt() async {
    final pass = _password;
    await widget.copyText(pass);
    if (mounted) setState(() => _copied = true);
    _clear?.cancel();
    _clear = Timer(const Duration(seconds: 60), () async {
      if (await widget.readClipboard() == pass) await widget.copyText('');
    });
  }

  Widget _choose(TextTheme t) {
    final w = passwordCopy;
    // Why the service said no, right above the button that will try again.
    final error = _error == null
        ? const <Widget>[]
        : [
            Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
              const Icon(Icons.error_outline, size: 20, color: Kit.paper),
              const SizedBox(width: Kit.s2),
              Expanded(child: Text(_error!, style: t.bodyMedium?.copyWith(fontWeight: FontWeight.w600))),
            ]),
            const SizedBox(height: Kit.s3),
          ];
    if (!_own) {
      return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(w['choose']!),
        const SizedBox(height: Kit.s3),
        ...error,
        FilledButton(
            key: UnattendedPasswordPanel.makeKey, onPressed: _busy ? null : _make, child: Text(w['generate']!)),
        const SizedBox(height: Kit.s2),
        TextButton(
            key: UnattendedPasswordPanel.ownKey,
            style: Kit.link,
            onPressed: () => setState(() {
                  _own = true;
                  _error = null;
                }),
            child: Text(w['own']!, style: Kit.linkText)),
      ]);
    }
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text(w['typed.label']!, style: t.titleMedium),
      const SizedBox(height: Kit.s2),
      TextField(
        key: UnattendedPasswordPanel.typedKey,
        controller: _typed,
        autofocus: true,
        obscureText: !_visible,
        enableSuggestions: false,
        autocorrect: false,
        onSubmitted: (_) {
          if (!_busy) _save();
        },
        decoration: InputDecoration(
          helperText: w['typed.hint'],
          suffixIcon: IconButton(
            tooltip: _visible ? w['hide'] : w['show'],
            icon: Icon(_visible ? Icons.visibility_off : Icons.visibility),
            onPressed: () => setState(() => _visible = !_visible),
          ),
        ),
      ),
      const SizedBox(height: Kit.s3),
      ...error,
      FilledButton(
          key: UnattendedPasswordPanel.saveKey, onPressed: _busy ? null : _save, child: Text(w['save']!)),
      const SizedBox(height: Kit.s2),
      TextButton(
          key: UnattendedPasswordPanel.makeKey,
          style: Kit.link,
          onPressed: _busy ? null : _make,
          child: Text(w['generate.instead']!, style: Kit.linkText)),
    ]);
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final w = passwordCopy;
    switch (_step) {
      case _Step.choose:
        return _choose(t);
      case _Step.shown:
        return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(w['shown.title']!, style: t.titleMedium),
          const SizedBox(height: Kit.s2),
          SelectableText(_password, key: UnattendedPasswordPanel.shownKey,
              style: t.headlineSmall?.copyWith(fontFamily: 'monospace')),
          const SizedBox(height: Kit.s2),
          Text(w['shown.body']!),
          if (_copied) ...[const SizedBox(height: Kit.s2), Text(w['copied']!, style: t.bodySmall)],
          const SizedBox(height: Kit.s3),
          Row(children: [
            OutlinedButton(onPressed: _copyIt, child: Text(w['copy']!)),
            const SizedBox(width: Kit.s2),
            FilledButton(
              onPressed: () {
                setState(() {
                  _password = '';
                  _step = _Step.saved;
                });
                widget.onSaved?.call();
              },
              child: Text(w['saved.button']!),
            ),
          ]),
        ]);
      case _Step.confirm:
        return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(w['confirm.title']!, style: t.titleMedium),
          const SizedBox(height: Kit.s2),
          Text(w['confirm.body']!),
          if (widget.removeTrusted != null)
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
              value: _removeTrusted,
              onChanged: (v) => setState(() => _removeTrusted = v ?? false),
              title: Text(w['confirm.trusted']!),
              subtitle: Text(w['confirm.trusted.why']!, style: t.bodySmall),
            ),
          const SizedBox(height: Kit.s2),
          Row(children: [
            FilledButton(onPressed: () => setState(() => _step = _Step.choose), child: Text(w['confirm.replace']!)),
            const SizedBox(width: Kit.s2),
            TextButton(onPressed: () => setState(() => _step = _Step.idle), child: Text(w['confirm.cancel']!)),
          ]),
        ]);
      case _Step.idle:
      case _Step.saved:
        return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          if (_step == _Step.saved) ...[
            Row(children: [
              const Icon(Icons.check_circle, color: Kit.ok),
              const SizedBox(width: Kit.s2),
              Text(w['saved']!),
            ]),
            const SizedBox(height: Kit.s3),
          ],
          Align(
            alignment: Alignment.centerLeft,
            child: OutlinedButton(
              key: UnattendedPasswordPanel.changeKey,
              onPressed: () => setState(() {
                _removeTrusted = false;
                _error = null;
                _step = _Step.confirm;
              }),
              child: Text(w['change']!),
            ),
          ),
        ]);
    }
  }
}
