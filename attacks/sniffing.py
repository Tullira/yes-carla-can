"""Target definitions for the Sensitive Information Sniffing attack (Confidentiality — C3).

This is a *passive* attack: the adversary only listens to the bus and never injects a
frame. By decoding traffic with the public DBC schema (``data/carla.dbc``), an attacker
with bus access can reconstruct privacy- and safety-sensitive information about the
vehicle and its occupant — most notably the live GPS position.

``SENSITIVE_MESSAGES`` maps each DBC message name considered confidential to a short
label and a category used to group readings in the live display:

    "MESSAGE_NAME": {"label": human-readable description, "category": grouping key}

Categories:
    location  — where the vehicle is (highest-impact leak)
    motion    — how the vehicle is moving (dynamics / heading)
    driver    — what the driver is doing (pedal / wheel / gear inputs)
    safety    — safety-relevant events
"""

SENSITIVE_MESSAGES = {
    # --- Location: tracking the vehicle / occupant (highest impact) ---
    "GNSS":         {"label": "GPS position (latitude / longitude)", "category": "location"},

    # --- Motion: driving dynamics and heading ---
    "IMU_ACCEL":    {"label": "acceleration (m/s^2)",                "category": "motion"},
    "IMU_GYRO":     {"label": "angular velocity (deg/s)",           "category": "motion"},
    "IMU_COMPASS":  {"label": "heading / orientation (deg)",        "category": "motion"},
    "RADAR_TARGET": {"label": "surrounding objects (vel/azi/depth)", "category": "motion"},

    # --- Driver behaviour: inferring intent from control inputs ---
    "THROTTLE":     {"label": "throttle input",                     "category": "driver"},
    "BRAKE":        {"label": "brake input",                        "category": "driver"},
    "STEER":        {"label": "steering input",                     "category": "driver"},
    "GEAR":         {"label": "selected gear",                      "category": "driver"},
    "REVERSE":      {"label": "reverse state",                      "category": "driver"},
    "HAND_BRAKE":   {"label": "hand brake state",                   "category": "driver"},

    # --- Safety events ---
    "COLLISION":    {"label": "collision intensity",                "category": "safety"},
}

# Display order for the category groups.
CATEGORY_ORDER = ["location", "motion", "driver", "safety"]
