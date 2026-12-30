import unittest
from unittest.mock import Mock, patch

import app as telemetry


def response(payload, status=200):
    result = Mock(status_code=status)
    result.json.return_value = payload
    result.text = str(payload)
    result.raise_for_status.return_value = None
    return result


class BleDeviceManagementTests(unittest.TestCase):
    def setUp(self):
        self.client = telemetry.app.test_client()
        self.mac = "50:54:7B:24:A6:2A"
        self._orig_bm6_mac = telemetry.BM6_MAC
        telemetry.BM6_MAC = self.mac
        self.row = {
            ".id": "*2ED",
            "address": self.mac,
            "name": "BM6-Cocchina",
            "persist": "true",
            "rssi": "-45",
            "last-seen": "2026-10-31 23:18:47",
        }

    def tearDown(self):
        telemetry.BM6_MAC = self._orig_bm6_mac

    @patch("app.requests.post")
    @patch("app.requests.get")
    def test_updates_knot_device_name(self, get, post):
        get.return_value = response([self.row])
        post.return_value = response([])

        result = self.client.post(
            f"/api/ble/devices/{self.mac}",
            json={"name": "BM6-Cocchina-new"},
        )

        self.assertEqual(result.status_code, 200, result.get_json())
        self.assertEqual(result.get_json()["device"]["name"], "BM6-Cocchina-new")
        post.assert_called_once()
        args, kwargs = post.call_args
        self.assertEqual(args[0], telemetry.KNOT_URL + "/set")
        self.assertEqual(
            kwargs["json"],
            {"numbers": "*2ED", "name": "BM6-Cocchina-new"},
        )

    @patch("app.requests.post")
    @patch("app.requests.get")
    def test_removes_knot_device_persistence(self, get, post):
        get.return_value = response([self.row])
        post.return_value = response([])

        result = self.client.post(
            f"/api/ble/devices/{self.mac}",
            json={"persist": False},
        )

        self.assertEqual(result.status_code, 200, result.get_json())
        self.assertFalse(result.get_json()["device"]["persist"])
        post.assert_called_once()
        args, kwargs = post.call_args
        self.assertEqual(args[0], telemetry.KNOT_URL + "/set")
        self.assertEqual(
            kwargs["json"],
            {"numbers": "*2ED", "persist": "false"},
        )

    @patch("app.requests.post")
    @patch("app.requests.get")
    def test_rejects_non_boolean_persistence(self, get, post):
        get.return_value = response([self.row])
        post.return_value = response([])

        result = self.client.post(
            f"/api/ble/devices/{self.mac}",
            json={"persist": "false"},
        )

        self.assertEqual(result.status_code, 400)
        post.assert_not_called()

    @patch("app.requests.post")
    @patch("app.requests.get")
    def test_bm6_rename_invalidates_cached_gatt_name(self, get, post):
        get.return_value = response([self.row])
        post.return_value = response([])
        telemetry._bm6_dev_name = "BM6-Cocchina"

        result = self.client.post(
            f"/api/ble/devices/{self.mac}",
            json={"name": "BM6-Cocchina-new"},
        )

        self.assertEqual(result.status_code, 200, result.get_json())
        self.assertIsNone(telemetry._bm6_dev_name)

    @patch("app.requests.post")
    @patch("app.requests.get")
    def test_rejects_malformed_mac_before_knot_request(self, get, post):
        malformed = (
            "not-a-mac",
            "50:54:7B:24:A6",
            "50:54:7B:24:A6:2A:00",
            "50:54:7B:24:A6:2G",
            "50-54-7B-24-A6-2A",
            "50:54:7B:24:A6:2A<script>",
        )
        for mac in malformed:
            with self.subTest(mac=mac):
                result = self.client.post(
                    f"/api/ble/devices/{mac}",
                    json={"persist": True},
                )
                self.assertEqual(result.status_code, 400)
        get.assert_not_called()
        post.assert_not_called()

    def test_settings_include_knot_management_controls(self):
        html = telemetry.SETTINGS_HTML
        for fragment in (
            "class='ble-name'",
            "bleSaveName",
            "bleSetPersist",
            "Make persistent",
            "Remove persistence",
        ):
            self.assertIn(fragment, html)
        self.assertLess(
            html.index('onclick="clearBle()"'),
            html.index("<h2>Victron devices</h2>"),
        )

    def test_ble_rows_escape_router_fields_without_inline_handlers(self):
        load_ble = telemetry.SETTINGS_HTML.split(
            "async function loadBle() {", 1
        )[1].split("async function bleUpdate", 1)[0]
        for fragment in ("${dev.mac}", "const rssi = dev.rssi", "onclick="):
            self.assertNotIn(fragment, load_ble)
        for fragment in (
            "esc(d.error)",
            "const mac = esc(dev.mac",
            "const rssi = esc(",
            "esc(dev.name",
            "esc(dev.note",
        ):
            self.assertIn(fragment, load_ble)
        self.assertEqual(load_ble.count('addEventListener("click"'), 2)

    def test_rejects_non_object_json(self):
        result = self.client.post(
            f"/api/ble/devices/{self.mac}",
            json=["name"],
        )

        self.assertEqual(result.status_code, 400)

    @patch("app.requests.post")
    @patch("app.requests.get")
    def test_secondary_bm6_rename_invalidates_cached_gatt_name(self, get, post):
        mot_mac = "AA:BB:CC:DD:EE:03"
        row = dict(self.row, address=mot_mac, name="BM6-Engine")
        get.return_value = response([row])
        post.return_value = response([])
        old_mac = telemetry.BM6_MOTORE_MAC
        try:
            telemetry.BM6_MOTORE_MAC = mot_mac
            telemetry._bm6_motore_dev_name = "BM6-Engine"
            result = self.client.post(
                f"/api/ble/devices/{mot_mac}",
                json={"name": "BM6-Engine-new"},
            )
            self.assertEqual(result.status_code, 200, result.get_json())
            self.assertIsNone(telemetry._bm6_motore_dev_name)
        finally:
            telemetry.BM6_MOTORE_MAC = old_mac


class SecondaryBm6Tests(unittest.TestCase):
    def setUp(self):
        self.client = telemetry.app.test_client()
        self._saved = (
            telemetry.BM6_MAC,
            telemetry.BM6_MOTORE_MAC,
            telemetry.BM6_MOTORE_LABEL,
            telemetry.BM6_BATTERY_TYPE,
            telemetry.BM6_MOTORE_BATTERY_TYPE,
            telemetry.GATT_STAGGER_SECONDS,
            dict(telemetry._bm6_keep),
            dict(telemetry._bm6_motore_keep),
            dict(telemetry._bm6_gatt_meta),
            dict(telemetry._runtime_cfg),
            dict(telemetry._ble_id_cache),
            telemetry._ble_id_cache_ts,
            telemetry._bm6_dev_name,
            telemetry._bm6_motore_dev_name,
        )

    def tearDown(self):
        (
            telemetry.BM6_MAC,
            telemetry.BM6_MOTORE_MAC,
            telemetry.BM6_MOTORE_LABEL,
            telemetry.BM6_BATTERY_TYPE,
            telemetry.BM6_MOTORE_BATTERY_TYPE,
            telemetry.GATT_STAGGER_SECONDS,
            bm6_keep,
            mot_keep,
            gatt_meta,
            rt_cfg,
            id_cache,
            telemetry._ble_id_cache_ts,
            telemetry._bm6_dev_name,
            telemetry._bm6_motore_dev_name,
        ) = self._saved
        telemetry._bm6_keep.clear()
        telemetry._bm6_keep.update(bm6_keep)
        telemetry._bm6_motore_keep.clear()
        telemetry._bm6_motore_keep.update(mot_keep)
        telemetry._bm6_gatt_meta.clear()
        telemetry._bm6_gatt_meta.update(gatt_meta)
        telemetry._runtime_cfg.clear()
        telemetry._runtime_cfg.update(rt_cfg)
        telemetry._ble_id_cache.clear()
        telemetry._ble_id_cache.update(id_cache)

    def test_empty_engine_battery_type_does_not_inherit_house_lifepo4_curve(self):
        telemetry.BM6_BATTERY_TYPE = "lifepo4"
        telemetry.BM6_MOTORE_BATTERY_TYPE = ""
        self.assertIsNotNone(telemetry.estimate_soc(13.24))
        self.assertIsNone(telemetry.estimate_soc(13.24, btype=telemetry.BM6_MOTORE_BATTERY_TYPE))

    def test_async_frame_extraction_isolates_by_pdev_and_handles_braces_in_text(self):
        telemetry.BM6_MAC = "AA:BB:CC:DD:EE:01"
        telemetry.BM6_MOTORE_MAC = "AA:BB:CC:DD:EE:03"
        # Fake decrypt mapping two distinct ciphertexts to two distinct d15507 frames
        hex_house = "11" * 16
        hex_engine = "22" * 16
        frame_house = bytes.fromhex("d155070013002e05210000000002ffff")   # 13.13V, 19C, 46%
        frame_engine = bytes.fromhex("d1550700150064052c0000000002ffff")  # 13.24V, 21C, 100%

        def fake_decrypt(ct, _key):
            return frame_house if ct == bytes.fromhex(hex_house) else frame_engine

        # Note raw '{' and '}' inside data-text to verify boundary splitting
        async_payload = (
            '[{".id":"*10","data-hex":"' + hex_house + '","data-text":"ab{cd}ef",'
            '"pdev":"BM6 house","time":"2026-12-30 22:10:01","type":"notification","uuid":"fff4"},'
            '{".id":"*11","data-hex":"' + hex_engine + '","data-text":"xy{z}",'
            '"pdev":"BM6-Engine","time":"2026-12-30 22:10:02","type":"notification","uuid":"fff4"}]'
        )
        with patch("app.aes_cbc_decrypt", side_effect=fake_decrypt):
            b_house, k_house = telemetry._extract_bm6_async_frame(
                async_payload, "BM6 house", telemetry.BM6_MAC
            )
            b_engine, k_engine = telemetry._extract_bm6_async_frame(
                async_payload, "BM6-Engine", telemetry.BM6_MOTORE_MAC
            )
        self.assertEqual(b_house, frame_house)
        self.assertEqual(k_house, ("*10", "2026-12-30 22:10:01"))
        self.assertEqual(b_engine, frame_engine)
        self.assertEqual(k_engine, ("*11", "2026-12-30 22:10:02"))

    @patch("app.requests.get")
    def test_fetch_devices_auto_includes_bm6_motore_when_ble_selection_active(self, get):
        telemetry.BM6_MAC = "AA:BB:CC:DD:EE:01"
        telemetry.BM6_MOTORE_MAC = "AA:BB:CC:DD:EE:03"
        telemetry.BM6_BATTERY_TYPE = "lifepo4"
        telemetry.BM6_MOTORE_BATTERY_TYPE = ""
        telemetry._bm6_keep.clear()
        telemetry._bm6_motore_keep.clear()
        telemetry._runtime_cfg["BLE_DEVICES"] = '["AA:BB:CC:DD:EE:01"]'
        telemetry._ble_id_cache.clear()
        telemetry._ble_id_cache_ts = 0.0

        row1 = {
            ".id": "*1",
            "address": "AA:BB:CC:DD:EE:01",
            "name": "BM6-House",
            "rssi": "-40",
            "last-seen": "2026-12-30 22:00:00",
            "ibeacon-major": "4428",
            "ibeacon-minor": "0",
            "last-data": "",
        }
        row2 = {
            ".id": "*2",
            "address": "AA:BB:CC:DD:EE:03",
            "name": "BM6-Engine",
            "rssi": "-80",
            "last-seen": "2026-12-30 22:00:05",
            "ibeacon-major": "4452",
            "ibeacon-minor": "5262",
            "last-data": "",
        }

        def side_effect(url, **_kwargs):
            if url == telemetry.KNOT_URL:
                return response([row1, row2])
            if url.endswith("/*1"):
                return response(row1)
            if url.endswith("/*2"):
                return response(row2)
            raise AssertionError(f"Unexpected URL {url}")

        get.side_effect = side_effect
        telemetry.fetch_devices()
        self.assertIsNotNone(telemetry._state["bm6"])
        self.assertIsNotNone(telemetry._state["bm6_motore"])
        self.assertEqual(telemetry._state["bm6_motore"]["mac"], "AA:BB:CC:DD:EE:03")
        self.assertEqual(telemetry._state["bm6_motore"]["rssi"], "-80")
        self.assertEqual(telemetry._state["bm6_motore"]["major"], 4452)
        self.assertEqual(telemetry._state["bm6_motore"]["minor"], 5262)

    @patch("app.data_usage_summary", return_value=None)
    @patch("app.outage_summary", return_value={"today": {"count": 0, "seconds": 0}, "yesterday": {"count": 0, "seconds": 0}, "week": []})
    def test_dashboard_and_api_visibility_for_bm6_motore(self, _out, _du):
        telemetry.BM6_MOTORE_MAC = ""
        html_off = self.client.get("/").get_data(as_text=True)
        self.assertIn('id="bm6-motore" style="display:none"', html_off)
        api_off = self.client.get("/api/data").get_json()
        self.assertFalse(api_off["bm6_motore_enabled"])

        telemetry.BM6_MOTORE_MAC = "AA:BB:CC:DD:EE:03"
        telemetry.BM6_MOTORE_LABEL = "BM6-TestVOLVO"
        html_on = self.client.get("/").get_data(as_text=True)
        self.assertIn('<div class="card" id="bm6-motore"></div>', html_on)
        self.assertIn("BM6-TestVOLVO", html_on)
        api_on = self.client.get("/api/data").get_json()
        self.assertTrue(api_on["bm6_motore_enabled"])
        self.assertEqual(api_on["bm6_motore_label"], "BM6-TestVOLVO")


if __name__ == "__main__":
    unittest.main()
