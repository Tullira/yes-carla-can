"""Unit tests for the CAN attacks implemented in cyberattacks_module.py.

Covers the three attack models from the design:
  - Fake Data Fabrication        (Integrity    — I1)
  - ECU Functionality Disabling  (Availability — A1)
  - Sensitive Information Sniffing (Confidentiality — C3)

The injection loops run forever by design, so each test uses a fake bus that raises
KeyboardInterrupt after a fixed number of frames and patches time.sleep / the ANSI
status printers to keep the suite fast and quiet.
"""
import json
from pathlib import Path

import cantools
import can
import pytest

import cyberattacks_module as cm
from attacks.ecu_disabling import ECU_DISABLE_TARGETS
from attacks.sniffing import SENSITIVE_MESSAGES, CATEGORY_ORDER
from attacks.reverse_engineering import FEATURE_CAN_ID_PAYLOAD_MAPPER
from attacks.fake_data_payloads import FAKE_DATA_PAYLOADS

DBC_PATH = Path(__file__).resolve().parent.parent / "data" / "carla.dbc"


@pytest.fixture(scope="module")
def db():
    return cantools.database.load_file(str(DBC_PATH))


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    """Silence the status panels and make the attack loops run instantly."""
    monkeypatch.setattr(cm, "_print_status", lambda *a, **k: None)
    monkeypatch.setattr(cm, "_print_sniff_status", lambda *a, **k: None)
    monkeypatch.setattr(cm.time, "sleep", lambda s: None)


class CaptureBus:
    """Fake bus that records sent frames and stops the loop after `limit` sends."""

    def __init__(self, limit):
        self.sent = []
        self.limit = limit

    def send(self, msg):
        self.sent.append(msg)
        if len(self.sent) >= self.limit:
            raise KeyboardInterrupt


class ReplayBus:
    """Fake bus that replays a fixed list of frames to a listener, then stops."""

    def __init__(self, frames):
        self._frames = list(frames)

    def recv(self, timeout=0):
        if self._frames:
            return self._frames.pop(0)
        raise KeyboardInterrupt


def _run(func, *args, **kwargs):
    """Run an attack loop until its fake bus raises KeyboardInterrupt."""
    with pytest.raises(KeyboardInterrupt):
        func(*args, **kwargs)


# ---------------------------------------------------------------------------
# Data module invariants
# ---------------------------------------------------------------------------


def test_ecu_disable_targets_are_well_formed(db):
    for target, spec in ECU_DISABLE_TARGETS.items():
        assert set(spec) == {"id", "payload", "description"}, target
        assert 0 <= spec["id"] <= 0x7FF, target
        assert spec["payload"], target
        assert all(isinstance(b, int) and 0 <= b <= 0xFF for b in spec["payload"]), target
        # the neutralizing payload must be a valid, decodable frame for its message
        decoded = db.decode_message(spec["id"], bytes(spec["payload"]))
        assert decoded, target


def test_ecu_disable_ids_match_reverse_engineering():
    # Targets that overlap with reverse-engineered features must use the same legit ID.
    assert ECU_DISABLE_TARGETS["hand_brake"]["id"] == FEATURE_CAN_ID_PAYLOAD_MAPPER["hand_brake"]["id"]
    assert ECU_DISABLE_TARGETS["reverse"]["id"] == FEATURE_CAN_ID_PAYLOAD_MAPPER["reverse"]["id"]
    assert ECU_DISABLE_TARGETS["lights"]["id"] == FEATURE_CAN_ID_PAYLOAD_MAPPER["lights_off"]["id"]


def test_sensitive_messages_use_known_categories():
    for name, meta in SENSITIVE_MESSAGES.items():
        assert set(meta) == {"label", "category"}, name
        assert meta["category"] in CATEGORY_ORDER, name
    # GPS location must be flagged as the top-impact confidentiality leak.
    assert SENSITIVE_MESSAGES["GNSS"]["category"] == "location"


# ---------------------------------------------------------------------------
# Fake Data Fabrication (I1)
# ---------------------------------------------------------------------------


def test_fake_data_keeps_legit_id_and_fabricates_payload(db):
    bus = CaptureBus(limit=len(FAKE_DATA_PAYLOADS["hand_brake"]))
    _run(cm.fake_data_func, bus, "hand_brake", 0, False)

    legit_id = FEATURE_CAN_ID_PAYLOAD_MAPPER["hand_brake"]["id"]
    assert {m.arbitration_id for m in bus.sent} == {legit_id}
    # curated fabricated payloads differ from the "real" reverse-engineered payload
    real_payload = FEATURE_CAN_ID_PAYLOAD_MAPPER["hand_brake"]["payload"]
    assert any(list(m.data) != real_payload for m in bus.sent)
    # every fabricated frame is still a decodable, valid-looking frame
    for m in bus.sent:
        assert db.decode_message(m.arbitration_id, m.data)


def test_fake_data_random_payload_preserves_dlc():
    bus = CaptureBus(limit=15)
    _run(cm.fake_data_func, bus, "reverse", 0, True)
    legit = FEATURE_CAN_ID_PAYLOAD_MAPPER["reverse"]
    assert all(m.arbitration_id == legit["id"] for m in bus.sent)
    assert all(len(m.data) == len(legit["payload"]) for m in bus.sent)


def test_fake_data_no_target_rotates_over_multiple_ids():
    bus = CaptureBus(limit=60)
    _run(cm.fake_data_func, bus, None, 0, False)
    assert len({m.arbitration_id for m in bus.sent}) > 1


def test_fake_data_rejects_unknown_target():
    with pytest.raises(ValueError):
        cm.fake_data_func(CaptureBus(1), "does_not_exist", 0, False)


# ---------------------------------------------------------------------------
# ECU Functionality Disabling (A1)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("target", list(ECU_DISABLE_TARGETS))
def test_ecu_disabling_injects_fixed_neutral_frame(target):
    spec = ECU_DISABLE_TARGETS[target]
    bus = CaptureBus(limit=5)
    _run(cm.ecu_disabling_func, bus, target, 0)
    assert all(m.arbitration_id == spec["id"] for m in bus.sent)
    assert all(list(m.data) == spec["payload"] for m in bus.sent)


def test_ecu_disabling_steering_centers_wheel(db):
    # STEER maps steer = (raw/255)*2 - 1; 128 -> ~0.0 (straight) => steering neutralized.
    raw = db.decode_message(ECU_DISABLE_TARGETS["steering"]["id"],
                            bytes(ECU_DISABLE_TARGETS["steering"]["payload"]))["STEER_signal"]
    assert raw == 128


def test_ecu_disabling_rejects_unknown_target():
    with pytest.raises(ValueError):
        cm.ecu_disabling_func(CaptureBus(1), "nope", 0)


# ---------------------------------------------------------------------------
# Sensitive Information Sniffing (C3)
# ---------------------------------------------------------------------------


def test_sniffing_decodes_and_exfiltrates_gps(db, tmp_path):
    gnss = db.get_message_by_name("GNSS")
    data = gnss.encode({"GNSS_LAT_signal": -8.0476, "GNSS_LON_signal": -34.8770})
    frames = [
        can.Message(arbitration_id=gnss.frame_id, data=data, is_extended_id=False, timestamp=1.0),
        # a non-sensitive / unknown ID must be ignored by the sniffer
        can.Message(arbitration_id=0x123, data=[0x00], is_extended_id=False, timestamp=1.1),
    ]
    log_path = tmp_path / "exfil.jsonl"
    _run(cm.sniffing_func, ReplayBus(frames), str(DBC_PATH), str(log_path))

    records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert [r["message"] for r in records] == ["GNSS"]  # unknown ID not logged
    signals = records[0]["signals"]
    assert abs(float(signals["GNSS_LAT_signal"]) - (-8.0476)) < 1e-3
    assert abs(float(signals["GNSS_LON_signal"]) - (-34.8770)) < 1e-3


def test_sniffing_is_passive(db):
    """The sniffer must never transmit a frame."""
    imu = db.get_message_by_name("IMU_COMPASS")
    frames = [can.Message(arbitration_id=imu.frame_id,
                          data=imu.encode({"IMU_COMPASS_signal": 90.0}),
                          is_extended_id=False, timestamp=1.0)]
    bus = ReplayBus(frames)
    bus.send = lambda msg: (_ for _ in ()).throw(AssertionError("sniffer must not send"))
    _run(cm.sniffing_func, bus, str(DBC_PATH), None)
