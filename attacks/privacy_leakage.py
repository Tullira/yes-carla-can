"""Target definitions for the Privacy Leakage attack (Confidentiality — C2).

Where Sensitive Information Sniffing (C3) decodes the *current* value of a sensitive
signal, Privacy Leakage accumulates those readings *over time* to reconstruct personal,
privacy-relevant information about the driver: the route they took (a GPS trajectory)
and how they drove it (a behaviour profile). Like all confidentiality attacks here it
is passive — it only listens and decodes, never transmitting a frame.

The attack targets:
  - the location message, whose signals rebuild the vehicle's physical trajectory;
  - a set of control messages whose signals profile the driver's behaviour over time.
"""

import math

# Message / signals that reveal the vehicle's physical location.
LOCATION_MESSAGE = "GNSS"
LOCATION_LAT_SIGNAL = "GNSS_LAT_signal"
LOCATION_LON_SIGNAL = "GNSS_LON_signal"

# Control messages whose signals profile the driver's behaviour (habits are private).
# message_name -> list of (signal_name, human label)
BEHAVIOR_SIGNALS = {
    "THROTTLE": [("THROTTLE_signal", "throttle")],
    "BRAKE":    [("BRAKE_signal", "brake")],
    "STEER":    [("STEER_signal", "steer")],
}


def haversine_m(lat1, lon1, lat2, lon2):
    """Great-circle distance between two (lat, lon) points, in metres."""
    radius = 6371000.0  # Earth mean radius (m)
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * radius * math.asin(min(1.0, math.sqrt(a)))
