import 'dart:io';

import 'package:flutter/material.dart';

/// The Target's Headless access switch (1.9.0, ADR 0006). Read it only as `== 'Y'`: upstream's
/// enable-* rule counts an unset option as on, and this one is off until someone turns it on.
const kOptionEnableHeadless = 'enable-headless';

/// System Settings > Privacy & Security > Full Disk Access.
const kFullDiskAccessPane = 'x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles';

/// Only an app with Full Disk Access can open this file (it always exists on a Mac).
const kFullDiskAccessProbe = '/Library/Application Support/com.apple.TCC/TCC.db';

/// Whether this app can read [path]: on a Mac, whether it has Full Disk Access. The service runs
/// from the same app, so it has the same answer.
Future<bool> fullDiskAccessGranted([String path = kFullDiskAccessProbe]) async {
  try {
    final f = await File(path).open();
    await f.close();
    return true;
  } on FileSystemException {
    return false;
  }
}

class HeadlessWords {
  static const advanced = 'Advanced';
  static const title = 'Headless access (for scripts)';
  static const help = 'Lets your other computers run commands and move files here from a script, with nothing on screen.';
  static const fdaStep = 'Scripts need Full Disk Access to reach Documents, Desktop and Downloads. '
      'Turn on Boring Remote in the list.';
  static const openFda = 'Open Full Disk Access';
  static const checkAgain = 'Check again';
  static const granted = 'Full Disk Access: granted.';
  static const notGranted = 'Full Disk Access: not granted yet.';
}

/// Settings > Security > Advanced (1.9.0 ticket 07): one switch, collapsed by default. Bridge-free;
/// the settings page passes the option's value and its setter.
class HeadlessAccessSection extends StatefulWidget {
  final bool on;
  final Future<void> Function(bool on) onChanged;

  /// The settings lock (Unlock Security Settings) is on: the switch shows but can't be flipped.
  final bool locked;

  /// Mac: whether this app has Full Disk Access ([fullDiskAccessGranted]), and opening its pane.
  /// Null hides the step (Windows).
  final Future<bool> Function()? fullDiskAccess;
  final VoidCallback? openFullDiskAccess;

  const HeadlessAccessSection({
    super.key,
    required this.on,
    required this.onChanged,
    this.locked = false,
    this.fullDiskAccess,
    this.openFullDiskAccess,
  });

  @override
  State<HeadlessAccessSection> createState() => _HeadlessAccessSectionState();
}

class _HeadlessAccessSectionState extends State<HeadlessAccessSection> {
  bool? _on; // what this section last set, until the page passes a new value
  bool? _fda; // the last probe; null until it answers

  @override
  void initState() {
    super.initState();
    _probe();
  }

  Future<void> _probe() async {
    final probe = widget.fullDiskAccess;
    if (probe == null) return;
    final granted = await probe();
    if (mounted) setState(() => _fda = granted);
  }

  @override
  void didUpdateWidget(HeadlessAccessSection old) {
    super.didUpdateWidget(old);
    if (old.on != widget.on) _on = null;
  }

  Future<void> _set(bool on) async {
    setState(() => _on = on);
    await widget.onChanged(on);
    if (on) _probe();
  }

  Widget _fdaStep(TextTheme t) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(HeadlessWords.fdaStep),
        const SizedBox(height: 8),
        if (_fda != null) Text(_fda! ? HeadlessWords.granted : HeadlessWords.notGranted, style: t.bodySmall),
        const SizedBox(height: 8),
        Wrap(spacing: 8, runSpacing: 8, children: [
          OutlinedButton(onPressed: widget.openFullDiskAccess, child: const Text(HeadlessWords.openFda)),
          TextButton(onPressed: _probe, child: const Text(HeadlessWords.checkAgain)),
        ]),
        const SizedBox(height: 8),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    return ExpansionTile(
      title: const Text(HeadlessWords.advanced),
      tilePadding: EdgeInsets.zero,
      childrenPadding: EdgeInsets.zero,
      expandedCrossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SwitchListTile(
          title: const Text(HeadlessWords.title),
          subtitle: Text(HeadlessWords.help, style: t.bodySmall),
          value: _on ?? widget.on,
          onChanged: widget.locked ? null : _set,
          contentPadding: EdgeInsets.zero,
        ),
        if ((_on ?? widget.on) && widget.fullDiskAccess != null) _fdaStep(t),
      ],
    );
  }
}
