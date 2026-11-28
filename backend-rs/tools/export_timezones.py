"""Export the time zone names the Python backend accepts to the file the Rust server embeds.

Run from backend-rs/ with the Python backend's environment:

    uv run --project ../backend python tools/export_timezones.py > crates/guardian-server/data/timezones.txt

A profile's time zone must be one of ``zoneinfo.available_timezones()``. In the backend's image those come from the
``tzdata`` package its lock file pins, so that package's list is the one exported. CI runs this again and fails when
the file differs, so a tzdata upgrade on the Python side cannot leave the Rust list behind.
"""

import importlib.resources
import sys

zones = importlib.resources.files("tzdata").joinpath("zones").read_text().split()
sys.stdout.write("".join(f"{zone}\n" for zone in sorted(zones)))
