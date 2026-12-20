"""Kasa constants shared by the adapter (adapters/kasa_energy.py), the queries (queries.py), the native tools
and the gateway (kasa.*).

They live in a leaf module (importing nothing from diego_os) so that importing a constant does not pull in the whole
adapters/ package (and with it an import cycle: queries -> adapters -> cuadra -> charge_dates -> queries).
"""

from __future__ import annotations

from datetime import timedelta

# The Echo's outlet (Alexa speaker): the same alias that kasa-energy's switch.py protects. Single source for the
# gateway (kasa.*) and get_desk_energy. If Diego renames it in the Kasa app, it must be changed here.
ECHO_OUTLETS = ("Alexa",)
# Boundary = first run in [B, B + 450 s): absorbs the :00:31 run and the ones 1-4 min late. It is half of the
# 15 min cadence, so the windows of two consecutive boundaries never overlap.
BOUNDARY_TOLERANCE_S = 450
BOUNDARY_TOLERANCE = timedelta(seconds=BOUNDARY_TOLERANCE_S)
QUARTERS_PER_HOUR = 4
PRESENCE_UNAVAILABLE = "mac_activity_unavailable"
