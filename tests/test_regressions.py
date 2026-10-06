"""Regression tests. Run on Windows: python -m unittest discover -s tests"""

import ctypes
import io
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import wifi_sta_monitor as m  # noqa: E402


def fake_bss_list(count: int, ie_size: int = 200):
    """Build a WLAN_BSS_LIST laid out the way Windows returns it: a contiguous
    array of fixed-size entries, IE blobs after the array, and ulIeOffset
    measured from the start of each entry."""
    fixed = ctypes.sizeof(m.WLAN_BSS_ENTRY)
    header = ctypes.sizeof(m.WLAN_BSS_LIST) - fixed
    total = header + count * fixed + count * ie_size
    buf = ctypes.create_string_buffer(total)
    listing = ctypes.cast(buf, ctypes.POINTER(m.WLAN_BSS_LIST)).contents
    listing.dwTotalSize = total
    listing.dwNumberOfItems = count
    first = ctypes.addressof(listing.wlanBssEntries)
    for index in range(count):
        entry = ctypes.cast(first + index * fixed, ctypes.POINTER(m.WLAN_BSS_ENTRY)).contents
        entry.dot11Bssid[:] = [0x02, 0, 0, 0, 0, index + 1]
        entry.lRssi = -40 - index
        entry.ulIeOffset = (count - index) * fixed + index * ie_size
        entry.ulIeSize = ie_size
    return buf


class WalkBssTest(unittest.TestCase):
    # A shielded RF box often has only a handful of APs. The parser used to
    # guess the layout from the first ulIeOffset and dropped every AP but the
    # first when fewer than 8 were visible.
    def test_every_ap_is_reported_for_small_and_large_lists(self):
        for count in (1, 2, 3, 7, 8, 50):
            with self.subTest(aps=count):
                buf = fake_bss_list(count)
                rows = m._walk_bss(ctypes.c_void_p(ctypes.addressof(buf)))
                self.assertEqual(
                    [row["ap_mac"] for row in rows],
                    [f"02:00:00:00:00:{index + 1:02X}" for index in range(count)],
                )


class StdioEncodingTest(unittest.TestCase):
    # Redirected output on a zh-TW Windows defaults to cp950, which cannot
    # encode emoji SSIDs or U+FFFD from non-UTF-8 SSIDs; `--scan --json > f`
    # crashed with UnicodeEncodeError instead of writing the scan.
    def test_redirected_output_accepts_any_ssid(self):
        out = io.TextIOWrapper(io.BytesIO(), encoding="cp950")
        err = io.TextIOWrapper(io.BytesIO(), encoding="cp950")
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            m._utf8_stdio()
            print("咖啡☕ �")
            sys.stdout.flush()
        self.assertEqual(out.buffer.getvalue().decode("utf-8").rstrip("\r\n"), "咖啡☕ �")

    def test_missing_stdout_is_ignored(self):
        # The PyInstaller GUI build runs without a console, so stdout is None.
        with mock.patch.object(sys, "stdout", None), mock.patch.object(sys, "stderr", None):
            m._utf8_stdio()


if __name__ == "__main__":
    unittest.main()
