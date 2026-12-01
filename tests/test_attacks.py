"""Unit tests for the CAN attacks implemented in cyberattacks_module.py.

Covers the attacks from the "Advanced Topics in Networking 1" checkpoint:
  - Request Overwhelming           (Availability — J1939 request flooding)
  - Communication Surveillance     (Confidentiality — C1)
  - Privacy Leakage                (Confidentiality — C2)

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
from attacks.request_overwhelming import (
    REQUESTABLE_PGNS,
    REQUEST_PF,
    build_request_id,
    build_request_payload,
    resolve_pgn,
)
from attacks.privacy_leakage import haversine_m

DBC_PATH = Path(__file__).resolve().parent.parent / "data" / "carla.dbc"


@pytest.fixture(scope="module")
def db():
    return cantools.database.load_file(str(DBC_PATH))


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    """Silence the status panels and make the attack loops run instantly."""
    monkeypatch.setattr(cm, "_print_status", lambda *a, **k: None)
    monkeypatch.setattr(cm, "_print_surveillance_status", lambda *a, **k: None)
    monkeypatch.setattr(cm, "_print_privacy_status", lambda *a, **k: None)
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
# Request Overwhelming (J1939 request flooding)
# ---------------------------------------------------------------------------


def test_build_request_id_matches_j1939_layout():
    # Classic J1939 request to Engine #1 (DA=0x00) from an off-board tool (SA=0xFA),
    # priority 6 -> the well-known 18EA00FA identifier.
    assert build_request_id(6, 0x00, 0xFA) == 0x18EA00FA
    # Field placement: priority bits 28..26, PF bits 23..16, DA bits 15..8, SA bits 7..0.
    rid = build_request_id(3, 0x21, 0x0B)
    assert (rid >> 26) & 0x7 == 3
    assert (rid >> 16) & 0xFF == REQUEST_PF
    assert (rid >> 8) & 0xFF == 0x21
    assert rid & 0xFF == 0x0B
    # Priority is masked to 3 bits.
    assert (build_request_id(0xFF, 0, 0) >> 26) & 0x7 == 0x7


def test_build_request_payload_is_little_endian_pgn():
    assert build_request_payload(0xFEEE) == [0xEE, 0xFE, 0x00]
    assert build_request_payload(0xF004) == [0x04, 0xF0, 0x00]
    assert len(build_request_payload(REQUESTABLE_PGNS["vehicle_speed"])) == 3


def test_resolve_pgn_accepts_names_and_numbers():
    assert resolve_pgn("engine_temperature") == 0xFEEE
    assert resolve_pgn("65262") == 0xFEEE
    assert resolve_pgn("0xFEEE") == 0xFEEE
    assert resolve_pgn(0xF004) == 0xF004
    with pytest.raises(ValueError):
        resolve_pgn("not_a_pgn")


def test_request_overwhelming_floods_extended_request_frames():
    bus = CaptureBus(limit=10)
    pgn = resolve_pgn("engine_temperature")
    _run(cm.request_overwhelming_func, bus, pgn, 0x00, 0xFA, 6, 0)
    assert len(bus.sent) == 10
    for m in bus.sent:
        assert m.is_extended_id is True
        assert m.arbitration_id == 0x18EA00FA
        assert list(m.data) == [0xEE, 0xFE, 0x00]


# ---------------------------------------------------------------------------
# C1. Communication Surveillance
# ---------------------------------------------------------------------------


def test_communication_surveillance_captures_traffic_map(db, tmp_path):
    gnss = db.get_message_by_name("GNSS")
    frames = [
        can.Message(arbitration_id=gnss.frame_id,
                    data=gnss.encode({"GNSS_LAT_signal": -8.05, "GNSS_LON_signal": -34.88}),
                    is_extended_id=False, timestamp=1.0),
        can.Message(arbitration_id=0x18EA00FA, data=[0xEE, 0xFE, 0x00],
                    is_extended_id=True, timestamp=1.2),
        can.Message(arbitration_id=gnss.frame_id,
                    data=gnss.encode({"GNSS_LAT_signal": -8.06, "GNSS_LON_signal": -34.89}),
                    is_extended_id=False, timestamp=1.5),
    ]
    log_path = tmp_path / "capture.jsonl"
    _run(cm.communication_surveillance_func, ReplayBus(frames), str(DBC_PATH), str(log_path))

    records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 3  # every observed frame is captured
    # extended J1939 frame kept as an unknown (not in the DBC) with its full 29-bit ID
    j1939 = next(r for r in records if r["arbitration_id"] == "0x18EA00FA")
    assert j1939["name"] is None
    # known frame is resolved to its DBC name
    assert any(r["name"] == "GNSS" for r in records)


def test_communication_surveillance_is_passive(db):
    frames = [can.Message(arbitration_id=0x600, data=[0, 0, 0, 0],
                          is_extended_id=False, timestamp=1.0)]
    bus = ReplayBus(frames)
    bus.send = lambda msg: (_ for _ in ()).throw(AssertionError("surveillance must not send"))
    _run(cm.communication_surveillance_func, bus, str(DBC_PATH), None)


# ---------------------------------------------------------------------------
# C2. Privacy Leakage
# ---------------------------------------------------------------------------


def test_haversine_distance_is_reasonable():
    assert haversine_m(0, 0, 0, 0) == 0
    # ~1 degree of latitude is ~111 km; allow a generous tolerance.
    d = haversine_m(0.0, 0.0, 1.0, 0.0)
    assert 110_000 < d < 112_000
    # symmetry
    assert haversine_m(-8.05, -34.88, -8.06, -34.89) == pytest.approx(
        haversine_m(-8.06, -34.89, -8.05, -34.88))


def test_privacy_leakage_reconstructs_trajectory(db, tmp_path):
    gnss = db.get_message_by_name("GNSS")
    thr = db.get_message_by_name("THROTTLE")
    frames = [
        can.Message(arbitration_id=gnss.frame_id,
                    data=gnss.encode({"GNSS_LAT_signal": -8.05, "GNSS_LON_signal": -34.88}),
                    is_extended_id=False, timestamp=1.0),
        can.Message(arbitration_id=thr.frame_id,
                    data=thr.encode({"THROTTLE_signal": 200}),
                    is_extended_id=False, timestamp=1.1),
        can.Message(arbitration_id=gnss.frame_id,
                    data=gnss.encode({"GNSS_LAT_signal": -8.06, "GNSS_LON_signal": -34.89}),
                    is_extended_id=False, timestamp=1.5),
    ]
    log_path = tmp_path / "track.jsonl"
    _run(cm.privacy_leakage_func, ReplayBus(frames), str(DBC_PATH), str(log_path))

    track = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(track) == 2  # only GPS fixes are exfiltrated to the track
    assert track[0]["distance_m"] == 0
    assert track[1]["distance_m"] > 0  # distance accumulates between fixes
    assert abs(track[0]["lat"] - (-8.05)) < 1e-3


def test_privacy_leakage_is_passive(db):
    gnss = db.get_message_by_name("GNSS")
    frames = [can.Message(arbitration_id=gnss.frame_id,
                          data=gnss.encode({"GNSS_LAT_signal": 1.0, "GNSS_LON_signal": 2.0}),
                          is_extended_id=False, timestamp=1.0)]
    bus = ReplayBus(frames)
    bus.send = lambda msg: (_ for _ in ()).throw(AssertionError("privacy leakage must not send"))
    _run(cm.privacy_leakage_func, bus, str(DBC_PATH), None)
