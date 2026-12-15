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

/// The Boring Remote kit: every colour, type and spacing token the v1.7 UI uses.
/// 1.9.2 (owner): light, like the system's own windows. `ink` is the page and `paper` the text on it,
/// so a filled button (paper under ink) is dark with light words.
/// Coral is for small marks only (cursor, selection): never text, never a fill under text. Focus is a dark
/// outline (1.9.2): a coral one round a box looks like an error.
class Kit {
  Kit._();

  static const Color ink = Color(0xFFFFFFFF); // page
  static const Color panel = Color(0xFFF6F6F6); // cards, sheet
  static const Color glass = Color(0xFFEFEFEF); // fields, hover
  static const Color line = Color(0xFFC8C8C8); // borders
  static const Color control = Color(0xFF8A8A8A); // a field's outline: 3:1 on the page, so it reads as a box to type in
  static const Color paper = Color(0xFF1A1A1A); // text
  static const Color muted = Color(0xFF5C5C5C); // secondary text
  static const Color coral = Color(0xFFFF5949); // accent, non-text only
  static const Color ok = Color(0xFF187A43); // done / allowed: Setup's green checks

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
  static final ButtonStyle link = TextButton.styleFrom(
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
      brightness: Brightness.light,
    );
    final text = _systemSpacing(base.textTheme).apply(bodyColor: paper, displayColor: paper);
    final border = OutlineInputBorder(
      borderRadius: BorderRadius.circular(radius),
      borderSide: const BorderSide(color: control),
    );
    return base.copyWith(
      scaffoldBackgroundColor: ink,
      canvasColor: ink,
      dividerColor: line,
      colorScheme: const ColorScheme.light(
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
        hintStyle: const TextStyle(color: muted),
        contentPadding: const EdgeInsets.symmetric(horizontal: s4, vertical: s4),
        border: border,
        enabledBorder: border,
        focusedBorder: border.copyWith(borderSide: const BorderSide(color: paper, width: 2)),
      ),
      textSelectionTheme: const TextSelectionThemeData(cursorColor: coral),
      bottomSheetTheme: const BottomSheetThemeData(
        backgroundColor: panel,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.vertical(top: Radius.circular(radius * 2))),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(foregroundColor: paper, shape: buttonShape),
      ),
      filledButtonTheme: FilledButtonThemeData(style: FilledButton.styleFrom(shape: buttonShape)),
      outlinedButtonTheme: OutlinedButtonThemeData(
          style: OutlinedButton.styleFrom(
              shape: buttonShape, foregroundColor: paper, side: const BorderSide(color: line))),
      listTileTheme: const ListTileThemeData(textColor: paper, iconColor: muted),
    );
  }
}
