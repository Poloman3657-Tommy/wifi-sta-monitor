"""Window layout persistence. Run on Windows: python -m unittest discover -s tests"""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import wifi_sta_gui as gui  # noqa: E402


class WindowLayoutTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "window.txt"
        patcher = mock.patch.object(gui, "window_layout_path", return_value=self.path)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_both_sash_positions_survive_a_restart(self):
        # Users drag both dividers to fit their screen; reopening must restore both.
        gui.save_window_layout("1160x900+10+20", 420, 650)
        self.assertEqual(gui.load_window_layout(), ("1160x900+10+20", 420, 650))

    def test_layout_saved_by_older_version_still_loads(self):
        # Existing installs have a two-line window.txt without the horizontal divider;
        # it must keep its geometry and vertical divider and fall back to the default ratio.
        self.path.write_text("1160x900+10+20\n420\n", encoding="utf-8")
        self.assertEqual(gui.load_window_layout(), ("1160x900+10+20", 420, None))

    def test_unreadable_divider_values_fall_back_to_defaults(self):
        self.path.write_text("1160x900+10+20\nabc\nxyz\n", encoding="utf-8")
        self.assertEqual(gui.load_window_layout(), ("1160x900+10+20", None, None))


if __name__ == "__main__":
    unittest.main()
