import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_svg/flutter_svg.dart';

import 'access.dart';
import 'headless.dart';
import 'kit.dart';
import '../widgets/license_key_field.dart';
import 'password.dart';
import 'simple_settings.dart' show kDownloadUrl;

export 'headless.dart' show kOptionEnableHeadless, fullDiskAccessGranted; // the home page wires Setup with these

/// Local option set to 'Y' once Setup finishes (or is skipped through to the end).
const kSetupDoneOption = 'boring-setup-done';

/// Local option that isn't empty while Setup is open (the step it's on), so a "Quit & Reopen" from macOS
/// comes back to it. Which steps are done is read from the computer itself, never from here.
const kSetupStepOption = 'boring-setup-step';

/// System Settings panes Setup and Settings' Access rows open (macOS 13+ resolves these old-style
/// ids; checked on macOS 26.6: "Screen & System Audio Recording", "Accessibility", "Input Monitoring").
const kScreenRecordingPane = 'x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture';
const kAccessibilityPane = 'x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility';
const kInputMonitoringPane = 'x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent';

/// 1.9.3: Remote Login's own sheet in General > Sharing, with its full disk access switch (the link
/// macOS's own SharingIntents uses; checked on macOS 26.7: it opens the sheet, not just the list).
const kRemoteLoginPane = 'x-apple.systempreferences:com.apple.Sharing-Settings.extension?Services_RemoteLogin';

/// 1.9.3: Remote Login is on when this Mac answers on port 22. Needs no admin and no bridge.
Future<bool> macRemoteLoginOn() => Socket.connect(InternetAddress.loopbackIPv4, 22, timeout: const Duration(seconds: 1))
    .then((s) {
      s.destroy();
      return true;
    })
    .catchError((_) => false);

/// The inbound app rule the MSI installs (res/msi CustomActions, named for people since v1.7 t17):
/// any port, every network type, so it covers Direct Link (TCP 21118) and LAN Discovery (UDP 21119). v1.7 t12.
const kWindowsRuleName = 'Boring Remote Service';

/// `netsh` arguments that read the rule, with its program path; exit code 0 means a rule by that
/// name is there ([windowsRuleAllowsExe] says whether it is for this exe). Needs no admin.
List<String> windowsRuleShowArgs() =>
    ['advfirewall', 'firewall', 'show', 'rule', 'name=$kWindowsRuleName', 'dir=in', 'verbose'];

/// True when one of the rules [windowsRuleShowArgs] printed is for [exe], so a copy of Boring Remote
/// outside the installed folder doesn't read green on someone else's rule. Matches the value, not the
/// "Program:" label, which Windows translates. Paths compare without case, as Windows does.
bool windowsRuleAllowsExe(String netshOutput, String exe) {
  final want = exe.trim().toLowerCase();
  return netshOutput.split(RegExp(r'\r?\n')).any((line) {
    final i = line.indexOf(':');
    return i > 0 && line.substring(i + 1).trim().toLowerCase() == want;
  });
}

/// Windows' own computer name for Setup's screen 1 (v1.7 review): COMPUTERNAME, which Windows keeps
/// in capitals, so the host name stands in when it is the same name in the case it was typed.
String windowsComputerName(Map<String, String> environment, String hostName) {
  final name = (environment['COMPUTERNAME'] ?? '').trim();
  final host = hostName.trim();
  return name.isEmpty || host.toUpperCase() == name.toUpperCase() ? host : name;
}

/// `powershell` arguments that add the same rule for [exe] as administrator: Windows asks once.
List<String> windowsRuleAddArgs(String exe) {
  final rule = 'advfirewall firewall add rule name="$kWindowsRuleName" dir=in action=allow '
      'program="$exe" enable=yes profile=any';
  return [
    '-NoProfile',
    '-Command',
    "Start-Process -FilePath netsh -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '${rule.replaceAll("'", "''")}'",
  ];
}

/// Where the other computer gets Boring Remote, copied from Setup's last screen (ticket 21).
/// The same page Settings gives (1.9.2: one link).
const kSetupDownloadUrl = kDownloadUrl;

/// First launch only: Setup shows until it has been finished once.
/// What [kSetupDoneOption] holds once Setup is finished. 1.9.3 added scripts (Headless access), files (Full
/// Disk Access) and Remote Login, so a computer that finished Setup before ('Y') opens it once more after the
/// update: the steps already on start checked, and only the new ones are left open.
const kSetupDoneValue = '1.9.3';

/// Local option (1.9.3): what Setup was asked to turn on: 'Y' everything, 'N' just screen and control,
/// unset not asked yet. Kept so a "Quit & Reopen" comes back to the same list.
const kSetupFullOption = 'boring-setup-full';
bool? setupFullChoice(String option) => option == 'Y' ? true : option == 'N' ? false : null;
bool setupNeeded(String doneOption) => doneOption != kSetupDoneValue;

/// Every word a buyer reads in Setup, in one place, for review (ticket 15, humanizer).
/// Quoted names (“Boring Remote”, “Quit & Reopen”) are exactly what macOS shows; on Windows,
/// “Yes” and “Allow access” are exactly what Windows shows. A `key@windows` entry replaces
/// `key` on Windows (v1.7 ticket 12).
const setupCopy = <String, String>{
  'list.title': 'Set up this Mac',
  'list.title@windows': 'Set up this computer',
  'list.body': 'Go top to bottom. Each step checks itself off.',
  'list.count': '{n} of {total} done',
  'list.loading': 'Checking what is already done…',
  'list.done': 'All done here. One thing left: your other computer.',
  'list.skipped': 'You skipped a step. You can do it now, or later in Settings.',
  'list.next': 'Next: your other computer',
  'list.only': 'Only connecting to other computers from here? Skip Setup',
  // Someone connected in can't use Setup, so it says how to get past it
  'home.why': 'Connected from another computer? Setup has to be finished at this one.',
  'home': 'Go to Home',
  'skip': 'Skip for now',
  'skip.confirm': 'Skip anyway',
  'skip.back': 'Go back',
  'skipped': 'Skipped',
  'redo': 'Do it now',
  'change': 'Change',
  // Name
  'name': 'Name this Mac',
  'name@windows': 'Name this computer',
  'name.body': 'Your other computers will see this name.',
  'name.hint': 'For example: Edit Bay 2',
  'name.button': 'Use this name',
  // What to turn on (1.9.3): everything, one switch at a time, or just screen and control
  'scope': 'Choose what your other computers can do',
  'scope.body': 'Pick one. Setup then takes you through each switch it needs, one at a time.',
  'scope.full': 'Everything',
  'scope.full.why': 'See the screen, use the mouse and keyboard, run scripts, reach your files, and log in by SSH. '
      'Best for your own computers.',
  'scope.full.why@windows': 'See the screen, use the mouse and keyboard, and run scripts. Best for your own computers.',
  'scope.basic': 'Just screen and control',
  'scope.basic.why': 'See the screen and use the mouse and keyboard. You can turn on the rest later in Settings.',
  'name.blank': 'Type a name first.',
  // The background service (1.9.2: its own step; it used to show up only as "Not ready" at the end)
  'service': 'Let other computers connect',
  'service.body': 'They can connect even when this window is closed, and after a restart.',
  'service.button': 'Turn it on',
  'service.busy': 'Turning it on…',
  'service.note': 'Your Mac asks for the password you log in with. That\'s normal.',
  'service.note@windows': 'Windows may ask “Do you want to allow this app to make changes to your device?” Click “Yes”.',
  'service.failed': "That didn't work. Click Turn it on again, and type the password you log in to this Mac with.",
  'service.failed@windows': "That didn't work. Click Turn it on again, then click “Yes” when Windows asks.",
  'service.skip.why': "If you skip, other computers can't connect to this one. You can still connect to them from here.",
  // The Mac switches
  'allow.body': 'Click the button. System Settings opens. Turn on the switch next to “Boring Remote”.',
  'allow.picture': 'It looks like this:',
  'screen': 'Let them see this screen',
  'screen.button': 'Open Screen Recording',
  'control': 'Let them use the mouse and keyboard',
  'control.button': 'Open Accessibility',
  'input': 'Let them use keyboard shortcuts',
  'input.button': 'Open Input Monitoring',
  'allow.box': 'If a box pops up first, click “Open System Settings”.',
  'allow.password': 'Your Mac may ask for your login password or fingerprint. That\'s normal.',
  'allow.quit': 'If your Mac asks to quit Boring Remote, click “Quit & Reopen”. Setup comes back to this step.',
  'allow.missing': 'No “Boring Remote” in the list? Click the + under the list, then pick Boring Remote in Applications.',
  'allow.waiting': "Waiting for that switch. This checks itself off once it's on.",
  'allow.skip.why': "If you skip, people who connect won't see this Mac's screen or be able to click anything. "
      'You can finish this later in Settings.',
  // Headless access (1.9.3): on from Setup, the same switch as Settings > Security > Advanced
  'headless': 'Let scripts reach this Mac',
  'headless@windows': 'Let scripts reach this computer',
  'headless.body': 'Your other computers can run commands and move files here from a script, with nothing on screen.',
  'headless.button': 'Turn it on',
  'headless.failed': "That didn't work. Click Turn it on again.",
  'headless.skip.why': "If you skip, scripts can't reach this Mac. Everything else works. "
      'You can turn it on later in Settings, under Security.',
  'headless.skip.why@windows': "If you skip, scripts can't reach this computer. Everything else works. "
      'You can turn it on later in Settings, under Security.',
  'fullDisk': 'Let scripts reach your files',
  'fullDisk.button': 'Open Full Disk Access',
  'fullDisk.skip.why': "If you skip, scripts can't reach Documents, Desktop or Downloads. Everything else works.",
  // Remote Login (1.9.3): SSH, so support can still reach this Mac if Boring Remote isn't running
  'remoteLogin': 'Turn on Remote Login',
  'remoteLogin.body': "Lets your support person fix this Mac even when Boring Remote isn't running. "
      'Click the button. System Settings opens right on Remote Login.',
  'remoteLogin.button': 'Open Remote Login',
  'remoteLogin.1': '1. Turn on the “Remote Login” switch at the top.',
  'remoteLogin.2': '2. Turn on “Allow full disk access for remote users”.',
  'remoteLogin.3': '3. Click “Done”.',
  'remoteLogin.waiting': "Waiting for Remote Login. This checks itself off once it's on.",
  'remoteLogin.locked': "Switch won't turn on, or flips back off? Your IT team's tools are probably locking it. "
      'Skip this step. Boring Remote covers everything without it.',
  'remoteLogin.skip.why': "Boring Remote works the same. Support just can't get in another way if Boring Remote stops.",
  // Windows: the app rule (ticket 12)
  'reach': 'Let computers on this network connect',
  'reach.body': 'Windows blocks other computers until you say yes. Click Allow.',
  'reach.button': 'Allow',
  'reach.yes': 'Windows asks “Do you want to allow this app to make changes to your device?” Click “Yes”.',
  'reach.box': 'If Windows shows a box about Boring Remote, tick every box in it and click “Allow access”.',
  'reach.failed': "That didn't work. Click Allow again, then click “Yes” when Windows asks.",
  'reach.skip.why': "If you skip, other computers may not be able to connect to this one. "
      'You can finish this later in Settings.',
  // Password (1.8.1: type your own or Boring Remote makes one, kit/password.dart)
  'password': 'Set a Boring Remote password',
  'password.body': "You'll type it on your other computer. It's not your Mac login password.",
  'password.body@windows': "You'll type it on your other computer. It's not your Windows password.",
  // License key (1.9.3): last, skippable; capitals and dashes don't matter (normalizeLicenseKey)
  'license': 'Add your license key',
  'license.body': "It's in your purchase email. Paste it or type it, capitals and dashes don't matter.",
  'license.hint': 'BLL-XXXX-XXXX-XXXX',
  'license.button': 'Check key',
  'license.skip.why': "Boring Remote works without it, but it can't install updates. You can add it later in Settings.",
  'password.skip.why': 'If you skip, someone has to be at this Mac to click Allow every time. '
      'You can set it later in Settings.',
  'password.skip.why@windows': 'If you skip, someone has to be at this computer to click Allow every time. '
      'You can set it later in Settings.',
  // After the list (ticket 21)
  'ready.title': 'Now your other computer',
  'ready.ok': 'Ready.',
  'ready.1': '1. On your other computer, open Boring Remote.',
  'ready.2': '2. Click “{name}” in the list. Not there? Type the Machine ID.',
  'ready.3': '3. Type the Boring Remote password above.',
  'ready.3.none': '3. Someone here clicks Allow.',
  'ready.get': "Don't have Boring Remote there yet? Copy the download link and open it on that computer.",
  'ready.copy': 'Copy download link',
  'ready.copied': 'Copied',
  'ready.done': 'Done',
};

/// Which computer Setup runs on: a Mac has switches in System Settings, Windows has one app rule (ticket 12).
enum SetupPlatform { mac, windows }

/// The steps, in the order they're done. The service comes before the Mac's switches and the password:
/// it's what serves a session and keeps the password.
enum SetupStep { name, scope, service, reach, screen, control, input, headless, fullDisk, remoteLogin, password, license }

/// Setup (1.9.2): one list, top to bottom. The first step that isn't done is open; the rest are one line
/// each. A step is checked off from what the computer says now, so one that's already on starts checked,
/// and macOS's "Quit & Reopen" comes back to the same place. Then one page about the other computer.
/// Bridge-free; the home page passes data and callbacks.
class SetupFlow extends StatefulWidget {
  static const nameKey = Key('setup-name');
  static Key stepKey(SetupStep s) => Key('setup-step-${s.name}');
  static const licenseKey = Key('setup-license');

  final SetupPlatform platform;

  /// The computer's own name, or the name already chosen ([nameSet]).
  final Future<String> computerName;
  final bool nameSet;
  final Future<void> Function(String name) onName;

  /// The Mac's switches, read again every [pollEvery].
  final bool Function() canSeeScreen;
  final bool Function() canControl;

  /// The third switch (Input Monitoring); null leaves it off the list.
  final bool Function()? canMonitorInput;

  /// 1.9.3: Headless access is on ([kOptionEnableHeadless] == 'Y'), and turning it on; null [turnOnHeadless]
  /// leaves the step off the list.
  final bool Function()? headlessOn;
  final Future<void> Function()? turnOnHeadless;

  /// 1.9.3 (Mac): Boring Remote has Full Disk Access ([fullDiskAccessGranted]); null leaves the step off.
  final Future<bool> Function()? fullDiskAccess;

  /// 1.9.3: Remote Login (SSH) is on ([macRemoteLoginOn]); null leaves the step off the list.
  final Future<bool> Function()? remoteLoginOn;
  final void Function(String url) openPane;
  final Duration pollEvery;

  /// A better read than the three above when there is one (kit/access.dart, ServeWatch): what macOS
  /// says now, not what this process was told when it started. Null keeps the three above.
  final Future<MacAccess?> Function()? switchesNow;

  /// "Switch is on but still not working?": clears the switches, asks again, opens System Settings.
  /// Null hides it.
  final Future<bool> Function()? clearSwitches;

  /// Windows: the installer's rule is there; [allowReach] asks Windows to add it.
  final Future<bool> Function() canBeReached;
  final Future<void> Function() allowReach;

  /// A password is set now (made here or typed; 1.8.1: both count the same).
  final bool passwordSet;

  /// Asks the service to make and set a new Unattended Password; returns it once, '' if refused.
  final Future<String> Function() generatePassword;

  /// Sets a typed Unattended Password: '' once the service took it, else what to tell the person.
  final Future<String> Function(String password) setPassword;

  /// The step it's on, each time that changes.
  final void Function(int step) onStep;
  final VoidCallback onDone;

  /// The same checks as Settings' Access. The ones about the background service are the [SetupStep.service]
  /// step (none of them: no such step); the last page shows whatever is still missing.
  final List<AccessCheck> readyChecks;

  /// 1.9.2: this computer's Machine ID and password on the last page (this_computer.dart). Made when that
  /// page opens, so it has the name chosen in step 1.
  final Widget Function()? thisComputer;
  final Future<void> Function(String text) copyText;

  /// 1.9.3: a License key is saved already. [checkLicense] saves the key it's given, asks the store,
  /// and returns the status word (license_key_field.dart); null leaves the step off the list.
  final bool licenseSet;

  /// 1.9.3: the choice already made ([setupFullChoice] of [kSetupFullOption]), and saving one. Null
  /// [onFullAccess] leaves the question off and keeps every step.
  final bool? fullAccess;
  final Future<void> Function(bool full)? onFullAccess;
  final Future<String> Function(String key)? checkLicense;

  const SetupFlow({
    super.key,
    this.platform = SetupPlatform.mac,
    required this.computerName,
    this.nameSet = false,
    required this.onName,
    required this.canSeeScreen,
    required this.canControl,
    required this.openPane,
    this.pollEvery = const Duration(seconds: 1),
    required this.canBeReached,
    required this.allowReach,
    required this.passwordSet,
    required this.generatePassword,
    required this.setPassword,
    required this.onStep,
    required this.onDone,
    this.canMonitorInput,
    this.remoteLoginOn,
    this.headlessOn,
    this.turnOnHeadless,
    this.fullDiskAccess,
    this.switchesNow,
    this.clearSwitches,
    this.readyChecks = const [],
    this.thisComputer,
    this.copyText = _clipboard,
    this.licenseSet = false,
    this.fullAccess,
    this.onFullAccess,
    this.checkLicense,
  });

  static Future<void> _clipboard(String text) => Clipboard.setData(ClipboardData(text: text));

  @override
  State<SetupFlow> createState() => _SetupFlowState();
}

class _SetupFlowState extends State<SetupFlow> {
  late final List<AccessCheck> _service = [
    for (final c in widget.readyChecks)
      if ([AccessWords.on, AccessWords.running, AccessWords.listening].contains(c.label)) c
  ];
  late bool? _full = widget.fullAccess;

  /// Scripts, files and Remote Login: on the list unless "Just screen and control" was picked.
  bool get _extras => widget.onFullAccess == null || _full != false;

  List<SetupStep> get _steps => [
    SetupStep.name,
    if (widget.onFullAccess != null) SetupStep.scope,
    if (_service.isNotEmpty) SetupStep.service,
    if (widget.platform == SetupPlatform.windows) SetupStep.reach,
    if (widget.platform == SetupPlatform.mac) ...[
      SetupStep.screen,
      SetupStep.control,
      if (widget.canMonitorInput != null) SetupStep.input,
    ],
    if (_extras && widget.turnOnHeadless != null) SetupStep.headless,
    if (_extras && widget.platform == SetupPlatform.mac) ...[
      if (widget.fullDiskAccess != null) SetupStep.fullDisk,
      if (widget.remoteLoginOn != null) SetupStep.remoteLogin,
    ],
    SetupStep.password,
    if (widget.checkLicense != null) SetupStep.license,
  ];

  /// Checked off for good this time round. The service and the rule stay checked once seen on: turning a
  /// switch on restarts the service, and a step that un-checks itself for a second would be noise.
  late final Set<SetupStep> _done = {
    if (widget.nameSet) SetupStep.name,
    if (widget.fullAccess != null) SetupStep.scope,
    if (widget.passwordSet) SetupStep.password,
    if (widget.licenseSet) SetupStep.license,
  };

  /// The Mac's switches on right now: these do un-check if one goes off.
  Set<SetupStep> _on = {};
  final Set<SetupStep> _skipped = {};
  final _name = TextEditingController();
  final _key = TextEditingController();
  String? _keyStatus;
  final _open = GlobalKey(); // the open step, to scroll to
  SetupStep? _clicked; // its button was clicked: what to do if it isn't working shows from then on
  SetupStep? _skipping, _was;
  bool _loaded = false, _reading = false, _busy = false, _failed = false;
  bool _blank = false, _made = false, _ready = false, _copied = false;
  Timer? _poll;
  Widget? _card;

  String _copy(String key) =>
      (widget.platform == SetupPlatform.windows ? setupCopy['$key@windows'] : null) ?? setupCopy[key]!;

  bool _isDone(SetupStep s) => _done.contains(s) || _on.contains(s);

  /// The first step still to do; null once there is none, or before the first read.
  SetupStep? get _now =>
      !_loaded ? null : _steps.where((s) => !_isDone(s) && !_skipped.contains(s)).firstOrNull;

  @override
  void initState() {
    super.initState();
    widget.computerName.then((n) {
      if (mounted && _name.text.isEmpty) setState(() => _name.text = n);
    });
    _read();
    _poll = Timer.periodic(widget.pollEvery, (_) => _read());
  }

  @override
  void dispose() {
    _poll?.cancel();
    _name.dispose();
    _key.dispose();
    super.dispose();
  }

  Set<SetupStep> _window() => {
        if (widget.canSeeScreen()) SetupStep.screen,
        if (widget.canControl()) SetupStep.control,
        if (widget.canMonitorInput?.call() ?? false) SetupStep.input,
      };

  Future<bool> _serviceUp() async {
    for (final c in _service) {
      if (!await c.read().catchError((_) => false)) return false;
    }
    return true;
  }

  /// Reads only. Nothing here opens a pane or raises a window: the person may be in the middle of
  /// System Settings, so the next step waits for them to click.
  Future<void> _read() async {
    if (_reading) return;
    _reading = true;
    var on = <SetupStep>{};
    if (widget.platform == SetupPlatform.mac) {
      final a = await widget.switchesNow?.call().catchError((_) => null);
      on = a == null
          ? _window()
          : {
              if (a.screen) SetupStep.screen,
              if (a.control) SetupStep.control,
              if (a.input) SetupStep.input,
            };
    }
    final service = _steps.contains(SetupStep.service) && !_isDone(SetupStep.service) && await _serviceUp();
    final headless = _steps.contains(SetupStep.headless) &&
        !_isDone(SetupStep.headless) &&
        (widget.headlessOn?.call() ?? false);
    final disk = _steps.contains(SetupStep.fullDisk) &&
        !_isDone(SetupStep.fullDisk) &&
        await widget.fullDiskAccess!().catchError((_) => false);
    final remote = _steps.contains(SetupStep.remoteLogin) &&
        !_isDone(SetupStep.remoteLogin) &&
        await widget.remoteLoginOn!().catchError((_) => false);
    final reach = _steps.contains(SetupStep.reach) &&
        !_isDone(SetupStep.reach) &&
        await widget.canBeReached().catchError((_) => false);
    _reading = false;
    if (!mounted) return;
    setState(() {
      _loaded = true;
      _on = on;
      if (service) _done.add(SetupStep.service);
      if (reach) _done.add(SetupStep.reach);
      if (remote) _done.add(SetupStep.remoteLogin);
      if (headless) _done.add(SetupStep.headless);
      if (disk) _done.add(SetupStep.fullDisk);
    });
    _moved();
  }

  /// After anything that can check a step off: tells the page, and scrolls to the step now open.
  void _moved() {
    final now = _now;
    if (!_loaded || now == _was) return;
    setState(() {
      _was = now;
      _failed = _blank = false;
      _skipping = null;
    });
    if (now != null) widget.onStep(_steps.indexOf(now));
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final c = _open.currentContext;
      if (c != null && c.mounted) {
        // Only as far as it takes: a step already on screen doesn't move.
        const slow = Duration(milliseconds: 200);
        Scrollable.ensureVisible(c, duration: slow, alignmentPolicy: ScrollPositionAlignmentPolicy.keepVisibleAtEnd)
            .then((_) {
          if (c.mounted) {
            Scrollable.ensureVisible(c, duration: slow, alignmentPolicy: ScrollPositionAlignmentPolicy.keepVisibleAtStart);
          }
        });
      }
    });
  }

  void _check(SetupStep s) {
    setState(() => _done.add(s));
    _moved();
  }

  Future<void> _saveName() async {
    final n = _name.text.trim();
    if (n.isEmpty) return setState(() => _blank = true);
    await widget.onName(n);
    if (mounted) _check(SetupStep.name);
  }

  /// Runs the one thing this step's button does, then looks at once whether it worked.
  Future<void> _do(SetupStep s, Future<void> Function() act, Future<bool> Function() worked) async {
    setState(() {
      _clicked = s;
      _busy = true;
      _failed = false;
    });
    await act().catchError((_) {});
    final ok = await worked().catchError((_) => false);
    if (!mounted) return;
    setState(() {
      _busy = false;
      _failed = !ok;
    });
    if (ok) _check(s);
  }

  Future<void> _startService() async {
    for (final c in _service) {
      if (!await c.read().catchError((_) => false)) return c.fix();
    }
  }

  void _openPane(SetupStep s, String pane) {
    setState(() => _clicked = s);
    widget.openPane(pane);
  }

  void _cleared() {
    setState(() {
      _on = {};
      _skipped.removeAll([SetupStep.screen, SetupStep.control, SetupStep.input]);
      _clicked = SetupStep.screen; // the clear already opened the first pane
    });
    _moved();
    _read();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    return LayoutBuilder(
        // Not a ListView: that builds only what's near, and Setup scrolls to steps that aren't yet.
        builder: (context, box) => SizedBox.expand(
            child: SingleChildScrollView(
            padding: Kit.page(box.maxWidth),
            child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch, children: _ready ? _readyPage(t) : _listPage(t)))));
  }

  List<Widget> _listPage(TextTheme t) {
    final now = _now;
    final done = _steps.where(_isDone).length;
    final over = _loaded && now == null;
    return [
      Text(_copy('list.title'), style: t.headlineSmall),
      const SizedBox(height: Kit.s2),
      Text(_copy('list.body')),
      const SizedBox(height: Kit.s1),
      Text(
          _loaded
              ? _copy('list.count').replaceFirst('{n}', '$done').replaceFirst('{total}', '${_steps.length}')
              : _copy('list.loading'),
          style: t.bodySmall),
      const SizedBox(height: Kit.s4),
      for (final s in _steps) s == now ? _openStep(t, s) : _line(t, s),
      const SizedBox(height: Kit.s5),
      if (over) ...[
        Text(_copy(done == _steps.length ? 'list.done' : 'list.skipped')),
        const SizedBox(height: Kit.s4),
        Align(
            alignment: Alignment.centerLeft,
            child: FilledButton(
                onPressed: () {
                  _poll?.cancel();
                  setState(() => _ready = true);
                },
                child: Text(_copy('list.next')))),
      ] else if (_loaded)
        Align(
            alignment: Alignment.centerLeft,
            child: TextButton(
                style: Kit.link,
                onPressed: widget.onDone,
                child: Text(_copy('list.only'), style: t.bodySmall?.merge(Kit.linkText)))),
    ];
  }

  /// A step's number, or its green check.
  Widget _mark(TextTheme t, SetupStep s, {bool open = false}) {
    if (_isDone(s)) return Icon(Icons.check_circle, size: 28, color: Kit.ok, semanticLabel: 'Done');
    return Container(
      width: 26,
      height: 26,
      margin: const EdgeInsets.all(1),
      alignment: Alignment.center,
      decoration: BoxDecoration(
          shape: BoxShape.circle,
          color: open ? Kit.paper : null,
          border: Border.all(color: open ? Kit.paper : Kit.control)),
      child: Text('${_steps.indexOf(s) + 1}',
          style: t.bodySmall?.copyWith(color: open ? Kit.ink : Kit.muted, fontWeight: FontWeight.w600)),
    );
  }

  /// A step that isn't the one to do now: one line.
  Widget _line(TextTheme t, SetupStep s) {
    final done = _isDone(s), skipped = !done && _skipped.contains(s);
    final action = skipped
        ? ('redo', () => setState(() => _skipped.remove(s)))
        : s == SetupStep.name && done
            ? ('change', () => setState(() => _done.remove(s)))
            : null;
    return SizedBox(
      key: SetupFlow.stepKey(s),
      height: 44,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: Kit.s4),
        child: Row(children: [
          _mark(t, s),
          const SizedBox(width: Kit.s3),
          Expanded(
              child: Text(_copy(s.name),
                  overflow: TextOverflow.ellipsis, style: done ? t.bodyMedium : t.bodyMedium?.copyWith(color: Kit.muted))),
          if (s == SetupStep.name && done) ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 160),
                child: Text(_name.text, overflow: TextOverflow.ellipsis, style: t.bodySmall)),
          if (skipped) Text(_copy('skipped'), style: t.bodySmall),
          if (action != null) ...[
            const SizedBox(width: Kit.s2),
            TextButton(
                onPressed: () {
                  action.$2();
                  _moved();
                },
                child: Text(_copy(action.$1))),
          ],
        ]),
      ),
    );
  }

  /// The one step to do now.
  Widget _openStep(TextTheme t, SetupStep s) => Container(
        key: SetupFlow.stepKey(s),
        margin: const EdgeInsets.symmetric(vertical: Kit.s2),
        padding: const EdgeInsets.all(Kit.s4),
        decoration: BoxDecoration(
          color: Kit.panel,
          borderRadius: BorderRadius.circular(Kit.radius),
          border: Border.all(color: Kit.line),
        ),
        child: Row(key: _open, crossAxisAlignment: CrossAxisAlignment.start, children: [
          _mark(t, s, open: true),
          const SizedBox(width: Kit.s3),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              SizedBox(height: 28, child: Align(alignment: Alignment.centerLeft, child: Text(_copy(s.name), style: t.titleMedium))),
              const SizedBox(height: Kit.s1),
              ...switch (s) {
                SetupStep.name => _nameStep(t),
                SetupStep.scope => _scopeStep(t),
                SetupStep.service => _askStep(t, s, () => _do(s, _startService, _serviceUp), ['service.note']),
                SetupStep.reach => _askStep(t, s, () => _do(s, widget.allowReach, widget.canBeReached), ['reach.yes', 'reach.box']),
                SetupStep.screen => _switchStep(t, s, kScreenRecordingPane, asksToQuit: true),
                SetupStep.control => _switchStep(t, s, kAccessibilityPane),
                SetupStep.input => _switchStep(t, s, kInputMonitoringPane, asksToQuit: true),
                SetupStep.headless => _askStep(t, s,
                    () => _do(s, widget.turnOnHeadless!, () async => widget.headlessOn?.call() ?? true), const []),
                SetupStep.fullDisk => _switchStep(t, s, kFullDiskAccessPane, asksToQuit: true,
                    why: 'fullDisk.skip.why'),
                SetupStep.remoteLogin => _remoteLoginStep(t),
                SetupStep.password => _passwordStep(t),
                SetupStep.license => _licenseStep(t),
              },
            ]),
          ),
        ]),
      );

  Future<void> _choose(bool full) async {
    setState(() => _full = full);
    await widget.onFullAccess?.call(full);
    if (mounted) _check(SetupStep.scope);
  }

  /// Two choices, each with what it turns on. The first is the main button.
  List<Widget> _scopeStep(TextTheme t) => [
        Text(_copy('scope.body')),
        const SizedBox(height: Kit.s3),
        FilledButton(onPressed: () => _choose(true), child: Text(_copy('scope.full'))),
        const SizedBox(height: Kit.s1),
        Text(_copy('scope.full.why'), style: t.bodySmall),
        const SizedBox(height: Kit.s3),
        OutlinedButton(onPressed: () => _choose(false), child: Text(_copy('scope.basic'))),
        const SizedBox(height: Kit.s1),
        Text(_copy('scope.basic.why'), style: t.bodySmall),
      ];

  List<Widget> _nameStep(TextTheme t) => [
        Text(_copy('name.body')),
        const SizedBox(height: Kit.s3),
        TextField(
          key: SetupFlow.nameKey,
          controller: _name,
          autofocus: true,
          decoration: InputDecoration(hintText: _copy('name.hint')),
          onSubmitted: (_) => _saveName(),
        ),
        if (_blank) ...[const SizedBox(height: Kit.s2), Text(_copy('name.blank'))],
        const SizedBox(height: Kit.s3),
        FilledButton(onPressed: _saveName, child: Text(_copy('name.button'))),
      ];

  /// One button, and the computer asks whether that's all right.
  List<Widget> _askStep(TextTheme t, SetupStep s, VoidCallback go, List<String> notes) => [
        Text(_copy('${s.name}.body')),
        const SizedBox(height: Kit.s3),
        FilledButton(
            onPressed: _busy ? null : go,
            child: Text(_copy(_busy && s == SetupStep.service ? 'service.busy' : '${s.name}.button'))),
        for (final n in notes) ...[const SizedBox(height: Kit.s2), Text(_copy(n), style: t.bodySmall)],
        if (_failed) ...[const SizedBox(height: Kit.s3), Text(_copy('${s.name}.failed'))],
        ..._skip(t, s, '${s.name}.skip.why'),
      ];

  List<Widget> _switchStep(TextTheme t, SetupStep s, String pane,
      {bool asksToQuit = false, String why = 'allow.skip.why'}) {
    final clicked = _clicked == s;
    final clear = widget.clearSwitches;
    return [
      Text(_copy('allow.body')),
      const SizedBox(height: Kit.s3),
      FilledButton(onPressed: () => _openPane(s, pane), child: Text(_copy('${s.name}.button'))),
      const SizedBox(height: Kit.s3),
      if (clicked)
        Text(_copy('allow.waiting'))
      else ...[
        Text(_copy('allow.picture'), style: t.bodySmall),
        const SizedBox(height: Kit.s1),
        const _SwitchPicture(),
      ],
      for (final n in clicked
          ? [if (asksToQuit) 'allow.quit', 'allow.missing']
          : ['allow.box', 'allow.password', if (asksToQuit) 'allow.quit']) ...[
        const SizedBox(height: Kit.s2),
        Text(_copy(n), style: t.bodySmall),
      ],
      if (clicked && clear != null && s != SetupStep.fullDisk) ...[
        const SizedBox(height: Kit.s4),
        SwitchesStuck(key: const ValueKey('switches-stuck'), clear: clear, onCleared: _cleared),
      ],
      ..._skip(t, s, why),
    ];
  }

  /// Remote Login: open its sheet, three things to turn on, checks itself off once port 22 answers.
  /// Church IT's tools often lock the switch, so the way out is said right there.
  List<Widget> _remoteLoginStep(TextTheme t) {
    const s = SetupStep.remoteLogin;
    return [
      Text(_copy('remoteLogin.body')),
      const SizedBox(height: Kit.s3),
      FilledButton(onPressed: () => _openPane(s, kRemoteLoginPane), child: Text(_copy('remoteLogin.button'))),
      const SizedBox(height: Kit.s3),
      for (final n in ['remoteLogin.1', 'remoteLogin.2', 'remoteLogin.3']) ...[
        Text(_copy(n)),
        const SizedBox(height: Kit.s1),
      ],
      if (_clicked == s) ...[const SizedBox(height: Kit.s2), Text(_copy('remoteLogin.waiting'))],
      const SizedBox(height: Kit.s2),
      Text(_copy('remoteLogin.locked'), style: t.bodySmall),
      ..._skip(t, s, 'remoteLogin.skip.why'),
    ];
  }

  List<Widget> _passwordStep(TextTheme t) => [
        Text(_copy('password.body')),
        const SizedBox(height: Kit.s3),
        UnattendedPasswordPanel(
          passwordSet: false,
          generate: () async {
            final pass = await widget.generatePassword();
            if (mounted && pass.isNotEmpty) setState(() => _made = true);
            return pass;
          },
          setTyped: widget.setPassword,
          copyText: widget.copyText,
          onSaved: () => _check(SetupStep.password),
        ),
        if (!_made) ..._skip(t, SetupStep.password, 'password.skip.why'),
      ];

  Future<void> _checkKey() async {
    final key = normalizeLicenseKey(_key.text);
    if (key.isEmpty) return;
    setState(() {
      _key.text = key;
      _busy = true;
      _keyStatus = null;
    });
    final status = await widget.checkLicense!(key).catchError((_) => 'network');
    if (!mounted) return;
    setState(() {
      _busy = false;
      _keyStatus = status;
    });
    // Good, or saved and the store can't be reached right now: either way the key is in.
    if (status == 'valid' || status == 'network') _check(SetupStep.license);
  }

  List<Widget> _licenseStep(TextTheme t) => [
        Text(_copy('license.body')),
        const SizedBox(height: Kit.s3),
        TextField(
          key: SetupFlow.licenseKey,
          controller: _key,
          autofocus: true,
          autocorrect: false,
          enableSuggestions: false,
          decoration: InputDecoration(hintText: _copy('license.hint')),
          onSubmitted: (_) => _checkKey(),
        ),
        if (_keyStatus != null && kLicenseKeyStatusText[_keyStatus] != null) ...[
          const SizedBox(height: Kit.s2),
          Text(kLicenseKeyStatusText[_keyStatus]!),
        ],
        const SizedBox(height: Kit.s3),
        FilledButton(onPressed: _busy ? null : _checkKey, child: Text(_copy('license.button'))),
        ..._skip(t, SetupStep.license, 'license.skip.why'),
      ];

  /// Skip is a link; it only skips after the person has read what skipping costs.
  List<Widget> _skip(TextTheme t, SetupStep s, String why) => [
        const SizedBox(height: Kit.s2),
        if (_skipping != s)
          TextButton(
              style: Kit.link,
              onPressed: () => setState(() => _skipping = s),
              child: Text(_copy('skip'), style: Kit.linkText))
        else ...[
          Text(_copy(why)),
          const SizedBox(height: Kit.s2),
          Row(children: [
            OutlinedButton(
                onPressed: () {
                  setState(() => _skipped.add(s));
                  _moved();
                },
                child: Text(_copy('skip.confirm'))),
            const SizedBox(width: Kit.s2),
            TextButton(onPressed: () => setState(() => _skipping = null), child: Text(_copy('skip.back'))),
          ]),
        ],
      ];

  List<Widget> _readyPage(TextTheme t) => [
        Text(_copy('ready.title'), style: t.headlineSmall),
        const SizedBox(height: Kit.s5),
        if (widget.readyChecks.isEmpty && widget.thisComputer == null)
          Row(children: [
            Icon(Icons.check_circle, color: Kit.ok),
            const SizedBox(width: Kit.s2),
            Text(_copy('ready.ok')),
          ])
        else if (widget.readyChecks.isNotEmpty)
          AccessStatus(
              checks: widget.readyChecks,
              clearSwitches: widget.clearSwitches,
              onlyMissing: widget.thisComputer != null),
        if (widget.thisComputer == null) const SizedBox(height: Kit.s4),
        if (widget.thisComputer != null) ...[_card ??= widget.thisComputer!(), const SizedBox(height: Kit.s4)],
        for (final k in ['ready.1', 'ready.2', _isDone(SetupStep.password) ? 'ready.3' : 'ready.3.none']) ...[
          Text(_copy(k).replaceFirst('{name}', _name.text.trim())),
          const SizedBox(height: Kit.s1),
        ],
        const SizedBox(height: Kit.s4),
        Text(_copy('ready.get'), style: t.bodySmall),
        const SizedBox(height: Kit.s2),
        Row(children: [
          Flexible(child: SelectableText(kSetupDownloadUrl, style: t.bodyMedium)),
          const SizedBox(width: Kit.s3),
          OutlinedButton(
            onPressed: () async {
              await widget.copyText(kSetupDownloadUrl);
              if (mounted) setState(() => _copied = true);
            },
            child: Text(_copy(_copied ? 'ready.copied' : 'ready.copy')),
          ),
        ]),
        const SizedBox(height: Kit.s5),
        Align(
            alignment: Alignment.centerLeft,
            child: FilledButton(onPressed: widget.onDone, child: Text(_copy('ready.done')))),
      ];
}

/// A picture of what to click in System Settings: the “Boring Remote” row with its switch on.
class _SwitchPicture extends StatelessWidget {
  const _SwitchPicture();

  static const _macSwitchOn = Color(0xFF0A84FF); // macOS's own switch blue, so the picture matches the screen

  @override
  Widget build(BuildContext context) => Container(
        width: 320,
        padding: const EdgeInsets.symmetric(horizontal: Kit.s3, vertical: Kit.s2),
        decoration: BoxDecoration(
          color: Kit.glass,
          borderRadius: BorderRadius.circular(Kit.radius),
          border: Border.all(color: Kit.line),
        ),
        child: Row(children: [
          SvgPicture.asset('assets/icon.svg', width: 24, height: 24),
          const SizedBox(width: Kit.s3),
          const Expanded(child: Text('Boring Remote')),
          Container(
            width: 38,
            height: 22,
            padding: const EdgeInsets.all(2),
            alignment: Alignment.centerRight,
            decoration: BoxDecoration(color: _macSwitchOn, borderRadius: BorderRadius.circular(11)),
            child: Container(
              width: 18,
              height: 18,
              decoration: BoxDecoration(color: Kit.ink, shape: BoxShape.circle),
            ),
          ),
        ]),
      );
}

/// Setup opening again after an update takes Home's place, and [setup] is held from someone connected in from
/// another computer. This row is outside that hold, so they still reach Home and connect on (daisy chain).
/// It finishes nothing: Setup is back the next time the app opens. A computer never set up ([setupBefore]
/// false) doesn't get it.
class SetupOverHome extends StatelessWidget {
  const SetupOverHome({super.key, required this.setup, required this.setupBefore, required this.onHome});
  final Widget setup;
  final bool setupBefore;
  final VoidCallback onHome;

  @override
  Widget build(BuildContext context) {
    if (!setupBefore) return setup;
    final data = Kit.theme();
    return Theme(
      data: data,
      child: Material(
        color: Kit.ink,
        child: Column(children: [
          Expanded(child: setup),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: Kit.s5, vertical: Kit.s3),
            child: Row(children: [
              Expanded(child: Text(setupCopy['home.why']!, style: data.textTheme.bodySmall)),
              const SizedBox(width: Kit.s4),
              OutlinedButton(onPressed: onHome, child: Text(setupCopy['home']!)),
            ]),
          ),
        ]),
      ),
    );
  }
}
