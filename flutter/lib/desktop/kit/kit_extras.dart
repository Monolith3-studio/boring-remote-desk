import 'package:flutter/material.dart';
import 'package:xterm/xterm.dart';

import 'kit.dart';

/// The kit for the extras (port forward, terminal, camera view). They sit inside upstream pages
/// that still call MyTheme.color(context), so the kit keeps the outer theme's extensions.
ThemeData kitThemeKeeping(BuildContext context) =>
    Kit.theme().copyWith(extensions: Theme.of(context).extensions.values);

/// The terminal stays dark in the light app (1.9.2): the remote program picks from the 16 ANSI
/// colours, which stay xterm's, and its yellows and whites can't be read on a white page.
/// Also the canvas around a camera's picture, as around a remote screen.
const kitDarkPage = Color(0xFF1E1E1E);
const kitTerminalTheme = TerminalTheme(
  cursor: Kit.coral,
  selection: Color(0xFF4A4A4A),
  foreground: Color(0xFFF2F2F2),
  background: kitDarkPage,
  black: Color(0XFF000000),
  red: Color(0XFFCD3131),
  green: Color(0XFF0DBC79),
  yellow: Color(0XFFE5E510),
  blue: Color(0XFF2472C8),
  magenta: Color(0XFFBC3FBC),
  cyan: Color(0XFF11A8CD),
  white: Color(0XFFE5E5E5),
  brightBlack: Color(0XFF666666),
  brightRed: Color(0XFFF14C4C),
  brightGreen: Color(0XFF23D18B),
  brightYellow: Color(0XFFF5F543),
  brightBlue: Color(0XFF3B8EEA),
  brightMagenta: Color(0XFFD670D6),
  brightCyan: Color(0XFF29B8DB),
  brightWhite: Color(0XFFFFFFFF),
  searchHitBackground: Color(0XFFFFFF2B),
  searchHitBackgroundCurrent: Color(0XFF31FF26),
  searchHitForeground: Color(0XFF000000),
);
