import 'dart:math' as math;

import 'package:flutter/material.dart';

/// What the buyer calls THIS machine (v1.7 ticket 12): "Mac" on the Mac build, "computer" on
/// Windows. Set once at startup (main.dart, before any window is built); Mac is the default.
/// boring-remote (v1.7 t26): the machine at the other end can be a PC, so a line about it says
/// "computer" in plain text on both builds. Use these words only for "this Mac" lines.
class KitWords {
  KitWords._();
  /// A machine on Home with no name yet. It can be a PC too (t26).
  static const unnamed = 'Unnamed computer';
  static String one = 'Mac';
  static String many = 'Macs';
  static void mac() {
    one = 'Mac';
    many = 'Macs';
  }

  static void windows() {
    one = 'computer';
    many = 'computers';
  }

  /// First letter capital, for a word that starts a label: "Computers", "Mac".
  static String cap(String s) => s.isEmpty ? s : s[0].toUpperCase() + s.substring(1);
}

/// The kit's colours, once for each look. kit_contrast_test.dart holds both to the same contrast.
class KitColors {
  final Color ink; // page
  final Color panel; // cards, sheet
  final Color glass; // fields, hover
  final Color line; // borders
  final Color control; // a field's outline: 3:1 on the page, so it reads as a box to type in
  final Color paper; // text
  final Color muted; // secondary text
  final Color ok; // done / allowed: Setup's green checks

  const KitColors._({
    required this.ink,
    required this.panel,
    required this.glass,
    required this.line,
    required this.control,
    required this.paper,
    required this.muted,
    required this.ok,
  });

  static const light = KitColors._(
    ink: Color(0xFFFFFFFF),
    panel: Color(0xFFF6F6F6),
    glass: Color(0xFFEFEFEF),
    line: Color(0xFFC8C8C8),
    control: Color(0xFF8A8A8A),
    paper: Color(0xFF1A1A1A),
    muted: Color(0xFF5C5C5C),
    ok: Color(0xFF187A43),
  );

  static const dark = KitColors._(
    ink: Color(0xFF1E1E1E),
    panel: Color(0xFF2A2A2A),
    glass: Color(0xFF363636),
    line: Color(0xFF4A4A4A),
    control: Color(0xFF8A8A8A),
    paper: Color(0xFFF2F2F2),
    muted: Color(0xFFB0B0B0),
    ok: Color(0xFF4CC27F),
  );
}

/// The Boring Remote kit: every colour, type and spacing token the v1.7 UI uses.
/// Light or dark, like the system's own windows (1.9.3). `ink` is the page and `paper` the text on it,
/// so a filled button (paper under ink) is dark with light words, and the other way round in dark.
/// Coral is for small marks only (cursor, selection): never text, never a fill under text. Focus is a dark
/// outline (light in dark): a coral one round a box looks like an error.
class Kit {
  Kit._();

  /// Which look is on (1.9.3). Set with the theme, before anything is drawn, and every open window
  /// is drawn again when it changes (common.dart, boringSetLook). So a widget reads Kit.ink while it
  /// builds and never keeps a colour.
  static bool dark = false;
  static KitColors get _c => dark ? KitColors.dark : KitColors.light;

  static Color get ink => _c.ink;
  static Color get panel => _c.panel;
  static Color get glass => _c.glass;
  static Color get line => _c.line;
  static Color get control => _c.control;
  static Color get paper => _c.paper;
  static Color get muted => _c.muted;
  static Color get ok => _c.ok;
  static const Color coral = Color(0xFFFF5949); // accent, non-text only

  // The app uses the platform UI font (SF Pro on Mac, Segoe UI on Windows), 2026-11-02.

  static const double s1 = 4, s2 = 8, s3 = 12, s4 = 16, s5 = 24, s6 = 32, s7 = 48;
  /// The same frame on Home, Settings and Setup: 32 from the left, and no wider than it reads, so on a
  /// big window a button stays near the words it belongs to.
  static EdgeInsets page(double width) => EdgeInsets.fromLTRB(s6, s6, math.max(s6, width - 720 - s6), s6);

  static const double radius = 10;

  /// Buttons: a small corner like the system's own, not a pill (1.9.2, owner).
  static const OutlinedBorder buttonShape =
      RoundedRectangleBorder(borderRadius: BorderRadius.all(Radius.circular(7)));

  /// A quiet action on its own line: its words start on the same left edge as the text above.
  static ButtonStyle get link => TextButton.styleFrom(
    foregroundColor: paper,
    padding: EdgeInsets.zero,
    minimumSize: const Size(0, 44),
    alignment: Alignment.centerLeft,
  );
  static const TextStyle linkText = TextStyle(decoration: TextDecoration.underline);

  /// Material spaces letters out for Roboto; the system fonts bring their own spacing.
  static TextTheme _systemSpacing(TextTheme t) {
    TextStyle? z(TextStyle? s) => s?.copyWith(letterSpacing: 0);
    return TextTheme(
      displayLarge: z(t.displayLarge), displayMedium: z(t.displayMedium), displaySmall: z(t.displaySmall),
      headlineLarge: z(t.headlineLarge), headlineMedium: z(t.headlineMedium), headlineSmall: z(t.headlineSmall),
      titleLarge: z(t.titleLarge), titleMedium: z(t.titleMedium), titleSmall: z(t.titleSmall),
      bodyLarge: z(t.bodyLarge), bodyMedium: z(t.bodyMedium), bodySmall: z(t.bodySmall),
      labelLarge: z(t.labelLarge), labelMedium: z(t.labelMedium), labelSmall: z(t.labelSmall),
    );
  }

  static ThemeData theme() {
    final base = ThemeData(
      useMaterial3: true,
      brightness: dark ? Brightness.dark : Brightness.light,
    );
    final text = _systemSpacing(base.textTheme).apply(bodyColor: paper, displayColor: paper);
    final border = OutlineInputBorder(
      borderRadius: BorderRadius.circular(radius),
      borderSide: BorderSide(color: control),
    );
    return base.copyWith(
      scaffoldBackgroundColor: ink,
      canvasColor: ink,
      dividerColor: line,
      colorScheme: base.colorScheme.copyWith(
        primary: paper,
        onPrimary: ink,
        secondary: coral,
        onSecondary: ink,
        surface: panel,
        onSurface: paper,
        outline: line,
      ),
      textTheme: text.copyWith(
        headlineSmall: text.headlineSmall?.copyWith(fontWeight: FontWeight.w700, fontSize: 22),
        titleMedium: text.titleMedium?.copyWith(fontWeight: FontWeight.w600),
        titleLarge: text.titleLarge?.copyWith(fontWeight: FontWeight.w600, fontSize: 20),
        bodyMedium: text.bodyMedium?.copyWith(fontSize: 16),
        bodySmall: text.bodySmall?.copyWith(color: muted, fontSize: 14),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: ink,
        hintStyle: TextStyle(color: muted),
        contentPadding: const EdgeInsets.symmetric(horizontal: s4, vertical: s4),
        border: border,
        enabledBorder: border,
        focusedBorder: border.copyWith(borderSide: BorderSide(color: paper, width: 2)),
      ),
      textSelectionTheme: const TextSelectionThemeData(cursorColor: coral),
      bottomSheetTheme: BottomSheetThemeData(
        backgroundColor: panel,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.vertical(top: Radius.circular(radius * 2))),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(foregroundColor: paper, shape: buttonShape),
      ),
      filledButtonTheme: FilledButtonThemeData(style: FilledButton.styleFrom(shape: buttonShape)),
      outlinedButtonTheme: OutlinedButtonThemeData(
          style: OutlinedButton.styleFrom(
              shape: buttonShape, foregroundColor: paper, side: BorderSide(color: line))),
      listTileTheme: ListTileThemeData(textColor: paper, iconColor: muted),
    );
  }
}
