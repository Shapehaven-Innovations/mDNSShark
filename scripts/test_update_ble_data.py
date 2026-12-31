import unittest
from update_ble_data import matcher_rows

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

if __name__ == "__main__":
    unittest.main()
