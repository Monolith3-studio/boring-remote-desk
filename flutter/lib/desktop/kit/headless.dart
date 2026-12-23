import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';

import 'kit.dart';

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

/// Remote Login's own sheet in System Settings > General > Sharing (1.9.3: straight to it, not the
/// list). It holds ssh's own Full Disk Access switch; the app's doesn't cover ssh.
const kSharingPane = 'x-apple.systempreferences:com.apple.Sharing-Settings.extension?Services_RemoteLogin';

/// That switch puts sshd-keygen-wrapper in the system TCC database, allowed (2) when on.
const kSshFullDiskAccessQuery = "select auth_value from access where service='kTCCServiceSystemPolicyAllFiles' "
    "and client='/usr/libexec/sshd-keygen-wrapper'";

/// Reads sqlite3's answer to [kSshFullDiskAccessQuery]: `2` is on; no row or another value is not
/// on. A failed run (this app has no Full Disk Access yet, so it can't open TCC.db) is unknown: null.
bool? parseSshFullDiskAccess(int exitCode, String stdout, [String stderr = '']) {
  if (exitCode != 0 || stderr.contains('authorization denied')) return null;
  return stdout.split('\n').any((row) => row.trim() == '2');
}

/// Whether ssh has Full Disk Access, or null when this app can't tell. sqlite3 runs as this app's
/// child, so it reads TCC.db under the app's own Full Disk Access. [run] is for tests.
Future<bool?> sshFullDiskAccessOn(
    {Future<ProcessResult> Function(String exe, List<String> args) run = Process.run}) async {
  try {
    final r = await run('/usr/bin/sqlite3', ['-readonly', kFullDiskAccessProbe, kSshFullDiskAccessQuery]);
    return parseSshFullDiskAccess(r.exitCode, '${r.stdout}', '${r.stderr}');
  } on ProcessException {
    return null;
  }
}

/// Local option (1.9.1 ticket 14): Advanced mode, which shows Headless access as a checklist. A UI
/// choice on this computer, not a security setting: stored like Setup's `boring-setup-done`, in the local
/// config, which a remote session can't set.
const kOptionAdvancedMode = 'boring-advanced-mode';

/// Advanced mode is on only as `'Y'`. Never chosen (unset): on when Headless access is, so a Mac
/// already using it on 1.9.0 keeps the section in view.
bool advancedModeOn(String option, {required bool headless}) => option.isEmpty ? headless : option == 'Y';

/// One step of the checklist, for tests.
Key headlessStepKey(int step) => ValueKey('headless-step-$step');

class HeadlessWords {
  static const advancedMode = 'Advanced mode';
  static const advancedHelp = 'Only if you run scripts or SSH into this Mac. Shows each switch to turn on, in order.';
  static const advancedHelpPc = 'Only if you run scripts on this computer from another one. Shows the switch to turn on.';
  static String progress(int done, int total) => '$done of $total done';
  static const allSet = 'All set. Scripts and SSH can reach this Mac.';
  static const allSetPc = 'All set. Scripts can reach this computer.';
  static const done = 'Done';
  static const title = 'Headless access (for scripts)';
  static const help = 'Lets your other computers run commands and move files here from a script, with nothing on screen.';
  static const fdaStep = 'Scripts need Full Disk Access to reach Documents, Desktop and Downloads. '
      'Click the button, then turn on the switch next to “Boring Remote”.';
  static const openFda = 'Open Full Disk Access';
  static const checkAgain = 'Check again';
  static const granted = 'Full Disk Access: granted.';
  static const notGranted = 'Full Disk Access: not granted yet.';
  static const sshStep = 'Only if you use SSH. Boring Remote\'s Full Disk Access doesn\'t cover it. Click Open Remote Login, turn on “Remote Login” at the top, '
      'then turn on “Allow full disk access for remote users”.';
  static const openSharing = 'Open Remote Login';
  static const sshOn = 'SSH Full Disk Access: granted.';
  static const sshNotOn = 'SSH Full Disk Access: not granted yet.';
  static const sshAfterFda = 'Do step 2 first. Until then, Boring Remote can\'t tell if this one is on.';
}

/// Settings > Security > Advanced (1.9.0 ticket 07): one switch. Bridge-free; the settings page
/// passes the option's value and its setter. 1.9.1 (ticket 14): an Advanced mode switch shows it as
/// a checklist, every step this computer needs for scripts and SSH, each turning green by itself.
class HeadlessAccessSection extends StatefulWidget {
  final bool on;
  final Future<void> Function(bool on) onChanged;

  /// The settings lock (Unlock Security Settings) is on: the switch shows but can't be flipped.
  final bool locked;

  /// Mac: whether this app has Full Disk Access ([fullDiskAccessGranted]), and opening its pane.
  /// Null hides the step (Windows).
  final Future<bool> Function()? fullDiskAccess;
  final VoidCallback? openFullDiskAccess;

  /// Mac (1.9.1 ticket 13): whether ssh has its own Full Disk Access ([sshFullDiskAccessOn], null
  /// while unknown), and opening the Sharing pane. Null hides the ssh step (Windows).
  final Future<bool?> Function()? sshFullDiskAccess;
  final VoidCallback? openSharing;

  /// Advanced mode ([advancedModeOn] of [kOptionAdvancedMode]) and saving it. Works under the
  /// settings lock and never changes [on]: off only hides the checklist.
  final bool advanced;
  final Future<void> Function(bool on)? onAdvancedChanged;

  /// How often the checklist re-reads the Full Disk Access switches while it shows.
  final Duration pollEvery;

  const HeadlessAccessSection({
    super.key,
    required this.on,
    required this.onChanged,
    this.locked = false,
    this.fullDiskAccess,
    this.openFullDiskAccess,
    this.sshFullDiskAccess,
    this.openSharing,
    this.advanced = false,
    this.onAdvancedChanged,
    this.pollEvery = const Duration(seconds: 3),
  });

  @override
  State<HeadlessAccessSection> createState() => _HeadlessAccessSectionState();
}

class _HeadlessAccessSectionState extends State<HeadlessAccessSection> {
  bool? _on; // what this section last set, until the page passes a new value
  bool? _advanced; // the same for Advanced mode
  bool? _fda; // the last probe; null until it answers
  bool? _ssh; // ssh's last probe; null until it answers, or while it can't tell
  bool _probing = false;
  Timer? _poll;

  bool get _headless => _on ?? widget.on;
  bool get _advancedOn => _advanced ?? widget.advanced;
  bool get _fdaShown => widget.fullDiskAccess != null;
  bool get _sshShown => widget.sshFullDiskAccess != null;

  @override
  void initState() {
    super.initState();
    _watch();
  }

  @override
  void dispose() {
    _poll?.cancel();
    super.dispose();
  }

  bool get _probesOn => (!_fdaShown || _fda == true) && (!_sshShown || _ssh == true);

  /// While the checklist shows: probe now, then every [HeadlessAccessSection.pollEvery].
  void _watch() {
    _poll?.cancel();
    _poll = null;
    if (!_advancedOn || (!_fdaShown && !_sshShown)) return;
    _probe();
    _poll = Timer.periodic(widget.pollEvery, (_) => _probe());
  }

  /// Probes the app's Full Disk Access and ssh's together (polled, on turning Headless access on,
  /// Check again). One at a time: a probe still running when the next is due skips that one. Once
  /// both are on, polling stops (TCC.db and sqlite3 every few seconds for nothing); a probe that finds
  /// one off again (Check again, Headless on) starts it again.
  Future<void> _probe() async {
    if (_probing) return;
    _probing = true;
    final fda = widget.fullDiskAccess, ssh = widget.sshFullDiskAccess;
    try {
      await Future.wait([
        if (fda != null) fda().then((granted) => _show(() => _fda = granted), onError: (_) {}),
        if (ssh != null) ssh().then((on) => _show(() => _ssh = on), onError: (_) {}),
      ]);
    } finally {
      _probing = false;
    }
    if (!mounted || !_advancedOn) return;
    if (_probesOn) {
      _poll?.cancel();
      _poll = null;
    } else {
      _poll ??= Timer.periodic(widget.pollEvery, (_) => _probe());
    }
  }

  void _show(VoidCallback change) {
    if (mounted) setState(change);
  }

  @override
  void didUpdateWidget(HeadlessAccessSection old) {
    super.didUpdateWidget(old);
    if (old.on != widget.on) _on = null;
    if (old.advanced != widget.advanced) _advanced = null;
    if (old.advanced != widget.advanced ||
        old.pollEvery != widget.pollEvery ||
        (old.fullDiskAccess == null) != (widget.fullDiskAccess == null) ||
        (old.sshFullDiskAccess == null) != (widget.sshFullDiskAccess == null)) {
      _watch();
    }
  }

  Future<void> _set(bool on) async {
    // Advanced mode on by default (never chosen) follows Headless access: save it first, so turning
    // Headless off here doesn't hide the checklist on the page's next build.
    final keep = _advanced == null && widget.advanced;
    setState(() {
      _on = on;
      if (keep) _advanced = true;
    });
    if (keep) await widget.onAdvancedChanged?.call(true);
    await widget.onChanged(on);
    if (on) _probe();
  }

  Future<void> _setAdvanced(bool on) async {
    setState(() => _advanced = on);
    _watch();
    await widget.onAdvancedChanged?.call(on);
  }

  // One Check again, on the last step's buttons: it re-probes both.
  Widget get _checkAgain => TextButton(onPressed: _probe, child: const Text(HeadlessWords.checkAgain));

  /// A numbered step: its number until it's on, then a green check.
  Widget _step(int n, bool done, Widget body, {bool center = false}) {
    return Row(
      key: headlessStepKey(n),
      crossAxisAlignment: center ? CrossAxisAlignment.center : CrossAxisAlignment.start,
      children: [
        Padding(
          padding: const EdgeInsets.only(right: 12),
          child: SizedBox(
            width: 24,
            height: 24,
            child: done
                ? Icon(Icons.check_circle, color: Kit.ok, semanticLabel: HeadlessWords.done)
                : DecoratedBox(
                    decoration: BoxDecoration(shape: BoxShape.circle, border: Border.all(color: Kit.muted)),
                    child: Center(child: Text('$n', style: TextStyle(fontSize: 12, color: Kit.muted))),
                  ),
          ),
        ),
        Expanded(child: body),
      ],
    );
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
          if (!_sshShown) _checkAgain,
        ]),
        const SizedBox(height: 16),
      ],
    );
  }

  Widget _sshStep(TextTheme t) {
    // ssh's switch reads only through the app's Full Disk Access: until step 2, say so.
    final line = _ssh != null
        ? (_ssh! ? HeadlessWords.sshOn : HeadlessWords.sshNotOn)
        : (_fda == false ? HeadlessWords.sshAfterFda : null);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(HeadlessWords.sshStep),
        const SizedBox(height: 8),
        if (line != null) Text(line, style: t.bodySmall),
        const SizedBox(height: 8),
        Wrap(spacing: 8, runSpacing: 8, children: [
          OutlinedButton(onPressed: widget.openSharing, child: const Text(HeadlessWords.openSharing)),
          _checkAgain,
        ]),
        const SizedBox(height: 16),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final mac = _fdaShown || _sshShown;
    final steps = [_headless, if (_fdaShown) _fda == true, if (_sshShown) _ssh == true];
    final done = steps.where((d) => d).length;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SwitchListTile(
          title: const Text(HeadlessWords.advancedMode),
          subtitle: Text(mac ? HeadlessWords.advancedHelp : HeadlessWords.advancedHelpPc, style: t.bodySmall),
          value: _advancedOn,
          onChanged: _setAdvanced,
          contentPadding: EdgeInsets.zero,
        ),
        if (_advancedOn) ...[
          const SizedBox(height: 8),
          Text(HeadlessWords.progress(done, steps.length), style: t.titleSmall),
          const SizedBox(height: 8),
          _step(
            1,
            _headless,
            SwitchListTile(
              title: const Text(HeadlessWords.title),
              subtitle: Text(HeadlessWords.help, style: t.bodySmall),
              value: _headless,
              onChanged: widget.locked ? null : _set,
              contentPadding: EdgeInsets.zero,
            ),
            center: true,
          ),
          const SizedBox(height: 8),
          if (_fdaShown) _step(2, _fda == true, _fdaStep(t)),
          if (_sshShown) _step(3, _ssh == true, _sshStep(t)),
          if (done == steps.length) Text(mac ? HeadlessWords.allSet : HeadlessWords.allSetPc),
        ],
      ],
    );
  }
}
