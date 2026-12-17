import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'appearance.dart';
import 'kit.dart';
import 'password.dart';

/// Where a buyer gets Boring Remote for another computer (ticket 15).
const kDownloadUrl = 'https://theboringremote.com/download';

/// One row under Advanced: a label and where it goes.
class SettingsLink {
  final String label;
  final VoidCallback onTap;
  const SettingsLink({required this.label, required this.onTap});
}

/// Settings (v1.7): one page. This Mac's name, Unattended Password, remote access, open at login,
/// updates, Access (t17); everything else sits behind Advanced. Bridge-free; the settings page
/// passes data and callbacks.
class SimpleSettings extends StatefulWidget {
  static const nameKey = Key('simple-settings-name');

  final String macName;
  final Future<void> Function(String name) onRename;

  /// The Unattended Password (1.8 ticket 05, 1.8.1 decision 2): typed here or made by Boring Remote
  /// (kit/password.dart). Set now, the service's generator, its typed-password setter ('' when it
  /// took it, else what to say), and Replace's "remove every Trusted Controller" (null hides it).
  /// A blank or default password never ships (ADR 0002).
  final bool passwordSet;
  final Future<String> Function() generatePassword;
  final Future<String> Function(String password) setPassword;
  final Future<void> Function()? removeTrusted;

  /// Other computers can get in: the service runs (v1.7 t17: its own switch, never tied to login).
  final bool remoteAccess;
  final void Function(bool on) onRemoteAccess;

  /// Opens the window at login (Mac); null hides the row. Never touches [remoteAccess].
  final bool? openAtLogin;
  final void Function(bool on)? onOpenAtLogin;

  /// The Access rows (kit/access.dart); null hides them.
  final Widget? access;

  /// Whoever is waiting to get in right now (kit/approval.dart), shown above Access.
  final Widget? waiting;

  /// Help: Save a support file (kit/support.dart, v1.7 t20); null hides it.
  final Widget? help;

  final bool checkUpdates;
  final void Function(bool on) onCheckUpdates;

  /// Automatic, Light or Dark (1.9.3, kit/appearance.dart); null hides it.
  final ThemeMode? appearance;
  final void Function(ThemeMode mode)? onAppearance;

  /// Advanced entries, in order (all settings, Trusted Controllers, tabs vs windows...).
  final List<SettingsLink> advanced;

  /// Opens Setup again (v1.7 t06); null hides the button.
  final VoidCallback? onRunSetup;

  /// Opens a web page (the download page); null hides the Download button.
  final void Function(String url)? openUrl;

  const SimpleSettings({
    super.key,
    required this.macName,
    required this.onRename,
    required this.passwordSet,
    required this.generatePassword,
    required this.setPassword,
    this.removeTrusted,
    required this.remoteAccess,
    required this.onRemoteAccess,
    this.openAtLogin,
    this.onOpenAtLogin,
    this.access,
    this.waiting,
    this.help,
    required this.checkUpdates,
    required this.onCheckUpdates,
    this.appearance,
    this.onAppearance,
    this.advanced = const [],
    this.onRunSetup,
    this.openUrl,
  });

  @override
  State<SimpleSettings> createState() => _SimpleSettingsState();
}

class _SimpleSettingsState extends State<SimpleSettings> {
  late final _name = TextEditingController(text: widget.macName);
  late String _savedName = widget.macName.trim();
  bool _nameSaved = false; // "Saved." shows for a moment
  Timer? _nameNote;
  bool? _savedPassword; // set once a password made here is saved, until the page passes a new passwordSet
  bool _confirmStop = false; // remote access off: say what it stops before it does
  bool? _openAtLogin; // what this page last set, until the page passes a new value
  bool _linkCopied = false;

  @override
  void didUpdateWidget(SimpleSettings old) {
    super.didUpdateWidget(old);
    if (old.passwordSet != widget.passwordSet) _savedPassword = null;
    if (old.openAtLogin != widget.openAtLogin) _openAtLogin = null;
  }

  @override
  void dispose() {
    _nameNote?.cancel();
    _name.dispose();
    super.dispose();
  }

  Widget _passwordSection(TextTheme t) {
    final isSet = _savedPassword ?? widget.passwordSet;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text('Boring Remote password', style: t.titleMedium),
        const SizedBox(height: Kit.s2),
        Text(isSet
            ? 'Set. Your other computers can connect with it when no one is here. See it on the Home screen.'
            : 'Not set. Someone has to be at this ${KitWords.one} to click Allow each time.'),
        const SizedBox(height: Kit.s2),
        UnattendedPasswordPanel(
          passwordSet: isSet,
          generate: widget.generatePassword,
          setTyped: widget.setPassword,
          removeTrusted: widget.removeTrusted,
          onSaved: () => setState(() => _savedPassword = true),
        ),
      ],
    );
  }

  /// Ticket 15: get Boring Remote onto the next computer in a couple of minutes.
  Widget _anotherSection(TextTheme t) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text('Set up another computer', style: t.titleMedium),
        const SizedBox(height: Kit.s2),
        Text('1. On the other computer, open theboringremote.com/download and download Boring Remote.'),
        const SizedBox(height: Kit.s1),
        const Text('2. Open it and follow Setup, top to bottom.'),
        const SizedBox(height: Kit.s1),
        Text("3. You'll see it by name on this ${KitWords.one}'s Home screen when both are on the same network."),
        const SizedBox(height: Kit.s3),
        Wrap(spacing: Kit.s2, runSpacing: Kit.s2, crossAxisAlignment: WrapCrossAlignment.center, children: [
          if (widget.openUrl != null)
            OutlinedButton(onPressed: () => widget.openUrl!(kDownloadUrl), child: const Text('Download Boring Remote')),
          TextButton(
            onPressed: () async {
              await Clipboard.setData(const ClipboardData(text: kDownloadUrl));
              if (mounted) setState(() => _linkCopied = true);
            },
            child: const Text('Copy the link'),
          ),
          if (_linkCopied) Text('Link copied.', style: t.bodySmall),
        ]),
      ],
    );
  }

  void _rename(String text) {
    final n = text.trim();
    if (n.isEmpty || n == _savedName) return;
    _savedName = n;
    widget.onRename(n);
    _nameNote?.cancel();
    setState(() => _nameSaved = true);
    _nameNote = Timer(const Duration(seconds: 3), () {
      if (mounted) setState(() => _nameSaved = false);
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    // 1.9.2: no wider than it reads, so on a big window a switch stays near its words.
    return LayoutBuilder(builder: (context, box) => ListView(
      padding: Kit.page(box.maxWidth),
      children: [
        Text('Settings', style: t.headlineSmall),
        const SizedBox(height: Kit.s5),
        Text("This ${KitWords.one}'s name", style: t.titleMedium),
        const SizedBox(height: Kit.s2),
        // 1.9.2: Return saves it, and so does leaving the box.
        Focus(
          canRequestFocus: false,
          skipTraversal: true,
          onFocusChange: (has) {
            if (!has && mounted) _rename(_name.text);
          },
          child: TextField(
            key: SimpleSettings.nameKey,
            controller: _name,
            decoration: const InputDecoration(hintText: 'The name other computers see'),
            onSubmitted: _rename,
          ),
        ),
        // The gap to the next group, so "Saved." moves nothing.
        SizedBox(
          height: Kit.s6,
          child: _nameSaved
              ? Row(children: [
                  Icon(Icons.check_circle, size: 18, color: Kit.ok),
                  const SizedBox(width: Kit.s1),
                  Text('Saved.', style: t.bodySmall),
                ])
              : null,
        ),
        _passwordSection(t),
        const SizedBox(height: Kit.s5),
        SwitchListTile(
          title: Text('Let other computers connect'),
          subtitle: Text('They can connect even when this window is closed, and after a restart.', style: t.bodySmall),
          value: widget.remoteAccess && !_confirmStop,
          onChanged: (on) => on ? widget.onRemoteAccess(true) : setState(() => _confirmStop = true),
          contentPadding: EdgeInsets.zero,
        ),
        if (_confirmStop) ...[
          // Off stops the service now, so the buyer reads exactly that before it happens.
          Text("Turn this off and other computers can't connect to this one, starting now. "
              'Turn it back on any time. Your ${KitWords.one} may ask you to confirm, and Boring Remote '
              'may restart.'),
          const SizedBox(height: Kit.s2),
          Row(children: [
            OutlinedButton(
              onPressed: () {
                setState(() => _confirmStop = false);
                widget.onRemoteAccess(false);
              },
              child: const Text('Turn off'),
            ),
            const SizedBox(width: Kit.s2),
            TextButton(onPressed: () => setState(() => _confirmStop = false), child: const Text('Keep it on')),
          ]),
          const SizedBox(height: Kit.s3),
        ],
        if (widget.openAtLogin != null)
          SwitchListTile(
            title: const Text('Open Boring Remote at login'),
            subtitle: Text('Opens this window when you log in. Other computers can connect either way.',
                style: t.bodySmall),
            value: _openAtLogin ?? widget.openAtLogin!,
            onChanged: (on) {
              setState(() => _openAtLogin = on);
              widget.onOpenAtLogin?.call(on);
            },
            contentPadding: EdgeInsets.zero,
          ),
        SwitchListTile(
          title: const Text('Check for updates'),
          value: widget.checkUpdates,
          onChanged: widget.onCheckUpdates,
          contentPadding: EdgeInsets.zero,
        ),
        if (widget.appearance != null) ...[
          const SizedBox(height: Kit.s5),
          Text('Appearance', style: t.titleMedium),
          const SizedBox(height: Kit.s1),
          Text("Automatic follows this ${KitWords.one}'s own light or dark setting.", style: t.bodySmall),
          const SizedBox(height: Kit.s3),
          AppearancePicker(mode: widget.appearance!, onPick: (m) => widget.onAppearance?.call(m)),
        ],
        if (widget.waiting != null) ...[
          const SizedBox(height: Kit.s6),
          widget.waiting!,
        ],
        if (widget.access != null) ...[
          const SizedBox(height: Kit.s6),
          widget.access!,
        ],
        const SizedBox(height: Kit.s6),
        _anotherSection(t),
        if (widget.help != null) ...[
          const SizedBox(height: Kit.s6),
          widget.help!,
        ],
        if (widget.advanced.isNotEmpty || widget.onRunSetup != null) ...[
          const SizedBox(height: Kit.s5),
          Text('Advanced', style: t.titleMedium),
          const SizedBox(height: Kit.s2),
          for (final l in [
            if (widget.onRunSetup != null) SettingsLink(label: 'Run Setup again', onTap: widget.onRunSetup!),
            ...widget.advanced,
          ])
            ListTile(
              title: Text(l.label),
              trailing: const Icon(Icons.chevron_right),
              contentPadding: EdgeInsets.zero,
              hoverColor: Kit.glass,
              onTap: l.onTap,
            ),
        ],
      ],
    ));
  }
}
