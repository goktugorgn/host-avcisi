import unittest
from unittest.mock import Mock, patch

from avci import __version__, widgets
from avci.tui import ASCII_LOGO, App


class LayoutTests(unittest.TestCase):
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

    @patch("avci.widgets.curses")
    def test_header_and_canvas_use_terminal_background(self, terminal):
        terminal.COLORS = 256
        widgets.palette()
        backgrounds = {pair: bg for pair, fg, bg in
                       (call.args for call in terminal.init_pair.call_args_list)}
        self.assertEqual(backgrounds[widgets.NORMAL], -1)
        self.assertEqual(backgrounds[widgets.HEAD], -1)
