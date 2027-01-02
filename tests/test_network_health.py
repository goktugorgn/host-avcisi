"""Simulated local route decisions only."""
from unittest import TestCase
from unittest.mock import Mock, patch

from avci import dialogs, routes, scanner
from avci.model import scope
from avci.options import ScanOptions
from avci.tui import App

NET = scope("192.168.2.0/24")
FIRST = routes.Route(str(NET), "192.168.2.1", "direct", "en0")
VIA = routes.Route("192.168.2.128/32", "192.168.2.128", "routed", "en0", gateway=FIRST.address)


@patch("avci.routes.local.interfaces", return_value=[("en0", "192.168.2.3", "24")])
class NetworkHealthTests(TestCase):
    def test_gateway_exception_does_not_hide_missing_local_route(self, _):
        with patch.object(routes, "snapshot", return_value=VIA) as lookup:
            notes = routes.health_warning(NET, FIRST)
            lookup.assert_called_once_with(scope(VIA.target))
            self.assertIn(VIA.address, notes[1])
            self.assertIn(VIA.gateway, notes[2])

    def test_normal_local_and_remote(self, _):
        with patch.object(routes, "snapshot", return_value=routes.Route(
                VIA.target, VIA.address, "direct", "en0")) as lookup:
            self.assertFalse(routes.health_warning(NET, FIRST))
            lookup.reset_mock()
            remote = scope("10.1.0.0/16")
            route = routes.Route(str(remote), "10.1.0.1", "tunnel", "utun1")
            self.assertFalse(routes.health_warning(remote, route))
            self.assertTrue(routes.health_warning(scope(VIA.target), VIA))
            lookup.assert_not_called()

    def test_skip_own_and_broadcast_addresses(self, interfaces):
        interfaces.return_value = [("en0", "192.168.2.2", "30")]
        net = scope("192.168.2.0/30")
        with patch.object(routes, "snapshot") as lookup:
            self.assertFalse(routes.health_warning(net, routes.Route(str(net), FIRST.address, "direct", "en0")))
            lookup.assert_not_called()

    def test_cancel_before_any_engine(self, _):
        app = App()
        app.screen = Mock()
        app.options = ScanOptions(route_mode="screen")
        app.inputs[0].value = str(NET)
        previous = app.devices
        with patch.object(routes, "snapshot", side_effect=[FIRST, VIA] * 4), \
                patch.object(dialogs, "choose", return_value=None) as choose, \
                patch.object(scanner, "run") as run, patch("avci.reachability.check") as ping:
            app.ping()
            app.run_plan(scanner.scan_plan(NET))
            app.run_plan(scanner.scan_plan(NET, stealth=True))
            app.run_plan(scanner.deep_plan(str(NET)))
            self.assertEqual(choose.call_count, 4)
            run.assert_not_called()
            ping.assert_not_called()
            self.assertIs(previous, app.devices)

    def test_continue_once_and_off(self, interfaces):
        app = App()
        app.screen = Mock()
        app.options = ScanOptions(route_mode="screen")
        with patch.object(routes, "snapshot", side_effect=[FIRST, VIA]), \
                patch.object(dialogs, "choose", return_value=1), \
                patch.object(scanner, "run", return_value=scanner.Result(None, "", cancelled=True)) as run:
            app.run_plan(scanner.scan_plan(NET))
            run.assert_called_once()
            interfaces.reset_mock()
            app.options = ScanOptions(route_mode="off")
            app.run_plan(scanner.scan_plan(NET))
            interfaces.assert_not_called()


class WarningDialogTests(TestCase):
    def test_default_cancel_escape_and_explicit_continue(self):
        app = App()
        app.screen = Mock()
        with patch.object(dialogs, "frame", return_value=Mock(w=64, height=21)), \
                patch.object(routes, "health_warning", return_value=("Yerel rota",)):
            for keys, expected in [(["\n"], False), (["\x1b"], False),
                                   ([dialogs.curses.KEY_DOWN, "\n"], True)]:
                app.screen.get_wch.side_effect = keys
                self.assertEqual(app.confirm_network_health(NET, FIRST), expected)
