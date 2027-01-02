from ipaddress import IPv4Address as IP
import unittest
from unittest.mock import Mock, patch

from avci import __version__, reachability, upgrade, widgets
from avci.model import Change, Device
from avci.tui import ASCII_LOGO, App, _display_change, table_columns


class LayoutTests(unittest.TestCase):
    @patch("avci.widgets.curses.has_colors", return_value=False)
    def test_update_below_version_and_shortcut_above_privileges(self, _colors):
        app = App()
        screen = Mock()
        for cols in (68, 110):
            for version, label in (("3.9.7", "Güncel sürüm v3.9.7"),
                                   ("3.10.0", "Yeni v3.10.0" if cols == 68 else "Güncel sürüm v3.10.0"),
                                   ("", "Commit abcdef12")):
                with self.subTest(cols=cols, version=version):
                    app.pending_update = upgrade.Update("12345678", "abcdef1234", version)
                    screen.getmaxyx.return_value = (21, cols)
                    grid = [[" "] * cols for _ in range(21)]

                    def paint(y, x, text, attr):
                        grid[y][x:x + len(text)] = text

                    screen.addstr.side_effect = paint
                    canvas = widgets.Canvas(screen)
                    app.header(canvas)
                    app.draw_scope(canvas)
                    self.assertIn("Enter Onayla", "".join(grid[-2]))
                    self.assertTrue("".join(grid[1]).startswith("  " + ASCII_LOGO[1] + " "))
                    self.assertTrue("".join(grid[1]).endswith(f"{label}  "))
                    self.assertTrue("".join(grid[-2]).endswith("Y Güncelle  "))
                    self.assertIn("Yönetici yetkisi", "".join(grid[-1]))

    def test_current_only_after_successful_check_on_all_tabs(self):
        app = App()
        canvas = Mock(height=21, w=64)
        app.header(canvas)
        self.assertFalse(any(call.args[0] == 1 and call.args[1] > 0 for call in canvas.put.call_args_list))
        app.update_checked = True
        for app.tab in range(4):
            canvas.reset_mock()
            app.header(canvas)
            canvas.put.assert_any_call(1, 58, "Güncel", widgets.GOOD, bold=True)
        app.restart_required = True
        canvas.reset_mock()
        app.header(canvas)
        canvas.put.assert_any_call(1, 52, "Yeniden açın", widgets.GOOD, bold=True)

    def test_privilege_badge_is_right_aligned_and_only_on_main_menu(self):
        app = App()
        cases = (
            (0, "user", "● Yönetici yetkisi etkin (sudo)", widgets.GOOD),
            (0, "", "● Yönetici yetkisi etkin (root)", widgets.GOOD),
            (501, "user", "● Yönetici yetkisi yok · Gerektiğinde sudo önerilir", widgets.ERROR),
            (501, "", "● Yönetici yetkisi yok · Gerektiğinde sudo önerilir", widgets.ERROR),
        )
        for uid, sudo_user, badge, color in cases:
            with self.subTest(uid=uid, sudo_user=sudo_user), \
                 patch("avci.tui.os.geteuid", return_value=uid), \
                 patch.dict("os.environ", SUDO_USER=sudo_user):
                for rows, cols in ((21, 68), (24, 110)):
                    canvas = Mock(height=rows, w=cols - 4)
                    x = canvas.w - widgets.width(badge)
                    self.assertGreaterEqual(x, 0)
                    app.tab = 0
                    app.header(canvas)
                    canvas.put.assert_any_call(rows - 1, x, badge, color, bold=True)
                    for tab in (1, 2, 3):
                        app.tab = tab
                        canvas.reset_mock()
                        app.header(canvas)
                        self.assertFalse(any(call.args[0] == rows - 1
                                             for call in canvas.put.call_args_list))

    @patch("avci.widgets.curses.has_colors", return_value=False)
    def test_header_and_card_edges_after_resize(self, _colors):
        app = App()
        screen = Mock()
        for cols in (166, 68, 80, 160):
            with self.subTest(cols=cols):
                grid = [[" "] * cols for _ in range(24)]
                screen.getmaxyx.return_value = (24, cols)

                def paint(y, x, text, attr):
                    grid[y][x:x + len(text)] = text

                screen.addstr.side_effect = paint
                canvas = widgets.Canvas(screen)
                app.header(canvas)
                app.draw_scope(canvas)
                top = "".join(grid[0])
                self.assertTrue(top.startswith("  " + ASCII_LOGO[0]))
                self.assertTrue(top.endswith(f"v{__version__}  ·  UTF-8  "))
                self.assertNotIn("Temizle", "".join(grid[14]))
                self.assertIn("Temizle", "".join(grid[13]))
                self.assertIn("Ağ arayüzü", "".join(grid[13]))
                self.assertIn("Filtre", "".join(grid[12]))
                self.assertIn("Düşük Trafik Modu Kapalı", "".join(grid[12]))
                self.assertIn("X Derin tarama", "".join(grid[13]))
                self.assertIn("Y ", "".join(grid[13]))
                self.assertIn("güncelle", "".join(grid[13]).lower())

    @patch("avci.widgets.curses")
    def test_header_and_canvas_use_terminal_background(self, terminal):
        terminal.COLORS = 256
        widgets.palette()
        pairs = {pair: (fg, bg) for pair, fg, bg in
                 (call.args for call in terminal.init_pair.call_args_list)}
        backgrounds = {pair: bg for pair, fg, bg in
                       (call.args for call in terminal.init_pair.call_args_list)}
        self.assertEqual(backgrounds[widgets.NORMAL], -1)
        self.assertEqual(backgrounds[widgets.HEAD], -1)
        self.assertEqual(pairs[widgets.LABEL][0], 203)
        self.assertEqual(pairs[widgets.HEAD][0], 45)
        self.assertNotIn(12, (fg for fg, _bg in pairs.values()))
        self.assertNotIn(13, (fg for fg, _bg in pairs.values()))


class TableLayoutTests(unittest.TestCase):
    def assert_fits(self, columns, width):
        previous_end = 0
        for _key, _title, x, size in columns:
            self.assertGreater(size, 1)
            self.assertGreaterEqual(x, previous_end)
            self.assertLessEqual(x + size, width)
            previous_end = x + size

    def test_report_columns_never_overlap(self):
        devices = [
            Device(IP("192.168.2.10"), vendor="LCFC(Hefei) Electronics Technology co., ltd",
                   mac="2c:cf:67:e2:7f:be", ports=(22, 139, 445, 3389, 8081, 8443),
                   labels="RDP, SSH, WEB, SMB,Pi-hole*, Enterprise"),
            Device(IP("192.168.2.11"), vendor="Synology Incorporated",
                   mac="90:09:d0:8a:2a:36", ports=tuple(range(79, 102)),
                   labels="WEB, SMB, NAS,Nginx*, Storage"),
        ]
        for width in (64, 72, 80, 96, 110, 168):
            with self.subTest(width=width):
                columns = table_columns(devices, width)
                self.assert_fits(columns, width)
                keys = [column[0] for column in columns]
                if width >= 96:
                    self.assertEqual(keys, ["ip", "vendor", "mac", "ports", "labels"])
                elif width >= 72:
                    self.assertEqual(keys, ["ip", "vendor", "mac", "ports"])
                else:
                    self.assertEqual(keys, ["ip", "vendor", "ports"])

    def test_name_and_vendor_share_the_list_and_name_changes_are_visible(self):
        old = Device(IP("192.0.2.7"), name="old", vendor="Vendor", ports=(80,))
        new = Device(old.ip, name="new", vendor=old.vendor, ports=old.ports)
        app = App()
        app.tab, app.rows = 1, [new]
        canvas = Mock(w=120, height=24)
        app.draw_table(canvas)
        self.assertIn("Vendor / new", str(canvas.put.call_args_list))
        self.assertEqual(_display_change(Change("Değişti", old, new), False), "Ad  old → new")

    def test_wide_table_keeps_long_port_and_label_values(self):
        device = Device(IP("192.168.2.11"), vendor="Synology Incorporated",
                        mac="90:09:d0:8a:2a:36", ports=(80, 111, 139, 443, 445, 2049, 5000, 5001, 9443),
                        labels="WEB, SMB, NAS,Nginx*, Storage")
        columns = table_columns([device], 164)
        self.assert_fits(columns, 164)
        ports = {key: size for key, _title, _x, size in columns}["ports"]
        self.assertGreaterEqual(ports - 1, len(device.services))

    def test_diff_and_ping_columns_fit(self):
        before = Device(IP("192.168.2.10"), ports=(22, 80))
        after = Device(IP("192.168.2.10"), ports=(22, 80, 443, 3389))
        for width in (64, 80, 120):
            diff = table_columns([Change("Değişti", before, after)], width, diff=True)
            self.assert_fits(diff, width)
            self.assertEqual([column[0] for column in diff], ["ip", "status", "change"])
            ping = table_columns([Device(IP("192.168.2.1"), labels=reachability.REPLIED)],
                                 width, ping_report=True)
            self.assert_fits(ping, width)
            self.assertEqual([column[0] for column in ping], ["ip", "status"])
