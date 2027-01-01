import pathlib
import tempfile
import unittest
from unittest import mock
from update_ble_data import matcher_rows, with_retired, write_table

MAP = {"switchbot": ("SwitchBot device", "smartHome"), "exicom": ("Exicom EV charger", "smartHome"), "bike": ("Bike", "smartHome")}
UART = "49535343-fe7d-4ae5-8fa9-9fafd205e455"

class MatcherRows(unittest.TestCase):
    def test_chip_maker_alone_is_dropped(self):
        rows, _ = matcher_rows([{"domain": "switchbot", "manufacturer_id": 89}, {"domain": "switchbot", "manufacturer_id": 741}], MAP)
        self.assertEqual(rows, {})

    def test_chip_maker_with_more_stays(self):
        rows, _ = matcher_rows([{"domain": "bike", "manufacturer_id": 89, "manufacturer_data_start": [84, 85]}], MAP)
        self.assertEqual(rows, {"mfr=89 start=5455": "Bike\tsmartHome"})

    def test_shared_serial_service_alone_is_dropped(self):
        self.assertEqual(matcher_rows([{"domain": "exicom", "service_uuid": UART}], MAP)[0], {})

    def test_own_service_stays(self):
        rows, _ = matcher_rows([{"domain": "switchbot", "service_data_uuid": "0000fd3d-0000-1000-8000-00805f9b34fb"}], MAP)
        self.assertEqual(rows, {"svcdata=FD3D": "SwitchBot device\tsmartHome"})

class RetiredRows(unittest.TestCase):
    def test_retired_id_keeps_its_name_and_a_new_owner_replaces_it(self):
        self.assertEqual(with_retired({"1": "New", "3": "Three"}, "1\tOld\n2\tTwo\n"), {"1": "New", "2": "Two", "3": "Three"})

    def test_an_empty_download_is_refused_although_old_rows_exist(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch("update_ble_data.OUT", pathlib.Path(folder)):
            table = pathlib.Path(folder) / "t.txt"
            table.write_text("2\tTwo\n10\tTen\n")
            with self.assertRaises(SystemExit):
                write_table("t.txt", {}, 1, report=[], retired_order=int)
            write_table("t.txt", {"10": "Ten", "3": "Three"}, 1, report=[], retired_order=int)
            self.assertEqual(table.read_text(), "2\tTwo\n3\tThree\n10\tTen\n")

if __name__ == "__main__":
    unittest.main()
