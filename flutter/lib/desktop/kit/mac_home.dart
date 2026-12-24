import 'dart:async';
import 'dart:io' show Platform;

import 'package:flutter/material.dart';

import 'kit.dart';
import 'lan_macs.dart';
import 'this_computer.dart' show machineIdGroups;

export 'this_computer.dart' show machineIdGroups;

/// One Mac on Home: the name a buyer sees, and the opaque target the caller connects to.
class MacEntry {
  final String name;
  final String target;

  /// The Target's pinned trust key when it has one (trust.dart [identitiesFromKnown]), else ''.
  final String identity;

  /// 1.9.5: the other addresses this machine was connected to at, newest first ([oneEntryPerMachine]).
  final List<String> older;
  const MacEntry({required this.name, required this.target, this.identity = '', this.older = const []});

  /// Every address it was connected to at, newest first; the row dials the first.
  List<String> get addresses => [target, ...older];

  /// What the Address box searches: the name, or any address, a Machine ID typed in groups too.
  bool matches(String q) {
    final digits = q.replaceAll(RegExp(r'[\s-]'), '');
    final at = RegExp(r'^\d+$').hasMatch(digits) ? digits : q;
    return name.toLowerCase().contains(q) || addresses.any((a) => a.toLowerCase().contains(at));
  }
}

/// 1.9.5: a machine's addresses on its row: a Machine ID in groups, anything else as it was dialled.
String addressLine(List<String> addresses) => [
      for (final a in addresses) RegExp(r'^\d+$').hasMatch(a) ? machineIdGroups(a) : a
    ].join('  ·  ');

/// boring-remote (v1.7 t26): "Used before" shows each machine once. A session's PeerConfig is saved
/// under the address dialled, so one machine has one entry per name, Wi-Fi IP, wired IP and
/// Tailscale IP. [newestFirst] is in recents order, so the first entry seen is the newest address.
/// Same trust key = same machine; an entry with no key joins the machine of that display name; a
/// nameless one with no key stays apart, since nothing says it is the same machine. Different keys
/// under one name are two machines. This only narrows what Home shows: nothing leaves disk, and any
/// older address still connects when typed. 1.9.5: the merged addresses stay on the row that is kept,
/// except one with no key under a name two machines share, since it could be either's.
List<MacEntry> oneEntryPerMachine(List<MacEntry> newestFirst) {
  final kept = <MacEntry>[];
  final keys = <String>[]; // the trust key each kept row stands for, '' while it has none
  final older = <List<String>>[]; // what each kept row was also connected to at
  void join(int i, MacEntry e) {
    if (e.target != kept[i].target && !older[i].contains(e.target)) older[i].add(e.target);
  }

  String named(MacEntry e) => e.name.trim().toLowerCase();
  for (final e in newestFirst) {
    final sameName = e.name == KitWords.unnamed
        ? const <int>[]
        : [for (var i = 0; i < kept.length; i++) if (named(kept[i]) == named(e)) i];
    if (e.identity.isEmpty) {
      if (sameName.length == 1) join(sameName.first, e);
      if (sameName.isNotEmpty) continue;
    } else {
      if (keys.contains(e.identity)) {
        join(keys.indexOf(e.identity), e);
        continue;
      }
      final noKey = sameName.where((i) => keys[i].isEmpty);
      if (noKey.isNotEmpty) {
        final i = noKey.first; // read once: noKey is lazy and the next line changes its answer
        keys[i] = e.identity; // the newer row of this name is this machine
        join(i, e);
        continue;
      }
    }
    kept.add(e);
    keys.add(e.identity);
    older.add([]);
  }
  return [
    for (var i = 0; i < kept.length; i++)
      MacEntry(name: kept[i].name, target: kept[i].target, identity: kept[i].identity, older: older[i])
  ];
}

/// Mac Home (v1.7): one Address box and the Macs list. Bridge-free; the home page passes data and callbacks.
class MacHome extends StatefulWidget {
  static const addressKey = Key('mac-home-address');
  static const addressTransferKey = Key('mac-home-address-transfer');

  /// boring-remote (v1.7 t29): the button that opens a transfer-only connection, with no remote screen.
  static const transferFiles = 'Transfer files';

  /// 1.9.2: the row connects; this says so.
  static const connect = 'Connect';

  /// What Home says while no other Boring Remote has answered on this network (ticket 21).
  static List<String> emptyLines() => [
        'No other computers found on this network yet.',
        '1. Open Boring Remote on the other computer and finish its Setup.',
        '2. Check both are on the same Wi-Fi or network.',
        "It shows up here by itself within a few seconds.",
      ];
  static const emptyTypeIt = "Not on this network? Type its Machine ID above. It's on that computer's Home screen.";

  /// One LAN Discovery cycle listens ~3 s; asking again every 6 s keeps the list live.
  static const discoverEvery = Duration(seconds: 6);

  final List<MacEntry> macs;

  /// Macs that answered LAN Discovery on this network.
  final List<LanMac> lan;

  /// Starts a LAN Discovery cycle; called on open and every [discoverEvery].
  final VoidCallback? discover;

  final void Function(String target) onConnect;

  /// boring-remote (v1.7 t29): opens File Transfer alone for a machine. Null hides the buttons.
  final void Function(String target)? onTransferFiles;

  /// Page-level notices (the update banner), shown above the Address box.
  final List<Widget> notices;

  /// 1.9.2: this computer's own Machine ID and password (this_computer.dart), first on Home.
  final Widget? thisComputer;

  const MacHome({
    super.key,
    required this.macs,
    required this.onConnect,
    this.onTransferFiles,
    this.notices = const [],
    this.lan = const [],
    this.discover,
    this.thisComputer,
  });

  @override
  State<MacHome> createState() => _MacHomeState();
}

class _MacHomeState extends State<MacHome> {
  final _address = TextEditingController();
  Timer? _discovery;

  @override
  void initState() {
    super.initState();
    final discover = widget.discover;
    if (discover != null) {
      discover();
      _discovery = Timer.periodic(MacHome.discoverEvery, (_) => discover());
    }
  }

  @override
  void dispose() {
    _discovery?.cancel();
    _address.dispose();
    super.dispose();
  }

  /// What the Address box dials: the Mac whose name matches (any case), one on this network first
  /// (its IP), then a recent one, else whatever was typed (an IP).
  String _typedTarget(String text) {
    final q = text.trim();
    // 1.8: a Machine ID typed in groups ("123 456 789") is the Machine ID.
    final digits = q.replaceAll(RegExp(r'[\s-]'), '');
    if (digits.isNotEmpty && RegExp(r'^\d+$').hasMatch(digits)) return digits;
    final low = q.toLowerCase();
    final here = widget.lan.where((m) => m.name.toLowerCase() == low);
    final recent = widget.macs.where((m) => m.name.toLowerCase() == low);
    return here.isNotEmpty ? here.first.ip : (recent.isNotEmpty ? recent.first.target : q);
  }

  void _submit(String text) {
    if (text.trim().isNotEmpty) widget.onConnect(_typedTarget(text));
  }

  /// boring-remote (v1.7 t29): the row or the box means control; this button means transfer only.
  /// A dark outline marks keyboard focus, as it does on the Address box.
  Widget? _transferButton(String Function() target, {Key? key}) {
    final open = widget.onTransferFiles;
    if (open == null) return null;
    return TextButton(
      key: key,
      style: ButtonStyle(
        foregroundColor: WidgetStatePropertyAll(Kit.muted),
        side: WidgetStateProperty.resolveWith((states) =>
            states.contains(WidgetState.focused) ? BorderSide(color: Kit.paper, width: 2) : BorderSide.none),
      ),
      onPressed: () => open(target()),
      child: const Text(MacHome.transferFiles),
    );
  }

  /// A computer's two actions: Connect, and transfer quieter beside it, as an icon on a narrow window.
  Widget _actions(String Function() target, {Key? transferKey, bool main = false}) {
    final open = widget.onTransferFiles;
    final narrow = MediaQuery.sizeOf(context).width < 600;
    final transfer = narrow && open != null
        ? IconButton(
            key: transferKey,
            tooltip: MacHome.transferFiles,
            icon: Icon(Icons.drive_file_move_outline, color: Kit.muted),
            onPressed: () => open(target()))
        : _transferButton(target, key: transferKey);
    void go() => widget.onConnect(target());
    return Row(mainAxisSize: MainAxisSize.min, children: [
      if (transfer != null) ...[transfer, SizedBox(width: narrow ? Kit.s1 : Kit.s2)],
      main
          ? FilledButton(onPressed: go, child: const Text(MacHome.connect))
          : OutlinedButton(onPressed: go, child: const Text(MacHome.connect)),
    ]);
  }

  @override
  Widget build(BuildContext context) {
    final group = Theme.of(context).textTheme.titleMedium;
    final q = _address.text.trim().toLowerCase();
    final shown = widget.macs.where((m) => m.matches(q)).toList();
    final here = filterLanMacs(widget.lan, q);
    final typedIp = isBareIp(q) && !widget.lan.any((m) => m.ip == q) ? q : null;
    // 1.9.2: the whole page scrolls, so a short window never cuts this computer's card off.
    // It fills the window even when the list is short.
    return LayoutBuilder(builder: (context, box) => SizedBox.expand(child: SingleChildScrollView(
      padding: Kit.page(box.maxWidth),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          ...widget.notices,
          if (widget.thisComputer != null) ...[widget.thisComputer!, const SizedBox(height: Kit.s5)],
          Text('Connect to a computer', style: Theme.of(context).textTheme.headlineSmall),
          const SizedBox(height: Kit.s4),
          TextField(
            key: MacHome.addressKey,
            controller: _address,
            autofocus: true,
            decoration: InputDecoration(
              hintText: 'Name or Machine ID, like 123 456 789',
              prefixIcon: Icon(Icons.search, color: Kit.muted),
              // boring-remote (v1.7 t29): Return is control, this is transfer, for the same target.
              suffixIcon: q.isEmpty
                  ? null
                  : Padding(
                      padding: const EdgeInsets.only(right: Kit.s2),
                      child: _actions(() => _typedTarget(_address.text), transferKey: MacHome.addressTransferKey, main: true),
                    ),
            ),
            onChanged: (_) => setState(() {}),
            onSubmitted: _submit,
          ),
          const SizedBox(height: Kit.s6),
          if (typedIp != null)
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: const Icon(Icons.arrow_forward),
              title: Text('Connect to $typedIp'),
              shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(Kit.radius)),
              hoverColor: Kit.glass,
              onTap: () => widget.onConnect(typedIp),
            ),
          if (here.isNotEmpty) ...[
            Text('On this network', style: group),
            for (final m in here)
              ListTile(
                contentPadding: EdgeInsets.zero,
                leading: const Icon(Icons.lan_outlined),
                title: Text(m.name),
                subtitle: Text(m.ip, style: TextStyle(color: Kit.muted)),
                trailing: _actions(() => m.ip),
                shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(Kit.radius)),
                hoverColor: Kit.glass,
                onTap: () => widget.onConnect(m.ip),
              ),
          ],
          if (widget.lan.isEmpty && q.isEmpty) ...[
            Text('On this network', style: group),
            const SizedBox(height: Kit.s2),
            for (final line in MacHome.emptyLines()) ...[Text(line), const SizedBox(height: Kit.s2)],
            Text(MacHome.emptyTypeIt, style: Theme.of(context).textTheme.bodySmall),
            const SizedBox(height: Kit.s4),
          ],
          if (shown.isNotEmpty) ...[
            if (here.isNotEmpty) const SizedBox(height: Kit.s5),
            Text('Recent', style: group),
          ],
          for (final m in shown)
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: const Icon(Icons.desktop_mac_outlined),
              title: Text(m.name),
              subtitle: Text(addressLine(m.addresses), style: TextStyle(color: Kit.muted)), // 1.9.5
              trailing: _actions(() => m.target),
              shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(Kit.radius)),
              hoverColor: Kit.glass,
              onTap: () => widget.onConnect(m.target),
            ),
        ],
      ),
    )));
  }
}

/// Server option: "Y" while the Boring Remote servers say another device holds this computer's
/// Machine ID (src/connect_plan.rs ID_CONFLICT_OPTION, review-v18 S4). The ID never changes.
const kBoringIdConflict = 'boring-machine-id-conflict';

/// What Home says while that lasts.
const machineIdConflictWords = "Another device is using this computer's Machine ID on the Boring Remote servers, "
    "so other computers can't reach it by Machine ID right now. On this network and over Tailscale it still works.";

class MachineIdConflictNotice extends StatelessWidget {
  const MachineIdConflictNotice({super.key});

  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.only(bottom: Kit.s4),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Icon(Icons.warning_amber_rounded, color: Kit.muted),
          const SizedBox(width: Kit.s2),
          Expanded(child: Text(machineIdConflictWords)),
        ]),
      );
}

/// 1.8.1: what Home says while the background service that serves sessions isn't running.
/// 1.8.3: Windows shows it too, with its own last two lines.
Map<String, String> get serviceCopy => Platform.isWindows ? _serviceCopyWindows : _serviceCopyMac;
const _serviceCopyMac = <String, String>{
  'down': "Other computers can't connect to this one right now. Boring Remote is turned off.",
  'start': 'Turn it on',
  'starting': 'Turning it on… Your Mac asks for its login password.',
  'failed': "That didn't work. Quit Boring Remote, drag it from the download into Applications again, "
      'open it, then click Turn it on.',
};
const _serviceCopyWindows = <String, String>{
  'down': "Other computers can't connect to this one right now. Boring Remote is turned off.",
  'start': 'Turn it on',
  'starting': 'Turning it on… Click Yes if Windows asks.',
  'failed': "That didn't work. Run the Boring Remote installer again, then click Turn it on.",
};

/// 1.8.1: Home's notice while the background service is down. [isDown] is checked when it shows;
/// [start] runs the admin repair (one macOS password prompt) and says whether it came up.
/// Bridge-free.
class ServiceDownNotice extends StatefulWidget {
  static const startKey = Key('service-start');
  final Future<bool> Function() isDown;
  final Future<bool> Function() start;

  /// 1.8.2: looked at again this often while Home is open, so a service that stops later shows too.
  final Duration recheckEvery;
  const ServiceDownNotice(
      {super.key, required this.isDown, required this.start, this.recheckEvery = const Duration(seconds: 10)});

  @override
  State<ServiceDownNotice> createState() => _ServiceDownNoticeState();
}

class _ServiceDownNoticeState extends State<ServiceDownNotice> {
  bool _down = false, _busy = false, _failed = false;
  Timer? _again;

  @override
  void initState() {
    super.initState();
    _look();
    _again = Timer.periodic(widget.recheckEvery, (_) => _look());
  }

  @override
  void dispose() {
    _again?.cancel();
    super.dispose();
  }

  void _look() {
    if (_busy) return;
    widget.isDown().then((d) {
      if (mounted && !_busy) setState(() => _down = d);
    }).catchError((_) {});
  }

  Future<void> _start() async {
    setState(() {
      _busy = true;
      _failed = false;
    });
    final up = await widget.start().catchError((_) => false);
    if (!mounted) return;
    setState(() {
      _busy = false;
      _down = !up;
      _failed = !up;
    });
  }

  @override
  Widget build(BuildContext context) {
    if (!_down) return const SizedBox.shrink();
    final t = Theme.of(context).textTheme;
    final w = serviceCopy;
    return Padding(
      padding: const EdgeInsets.only(bottom: Kit.s4),
      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Icon(Icons.warning_amber_rounded, color: Kit.muted),
        const SizedBox(width: Kit.s2),
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(w['down']!),
            const SizedBox(height: Kit.s2),
            if (_busy)
              Text(w['starting']!, style: t.bodySmall)
            else
              FilledButton(key: ServiceDownNotice.startKey, onPressed: _start, child: Text(w['start']!)),
            if (_failed) ...[const SizedBox(height: Kit.s2), Text(w['failed']!, style: t.bodySmall)],
          ]),
        ),
      ]),
    );
  }
}
