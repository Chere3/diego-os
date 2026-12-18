"""Constantes de Kasa compartidas por el adaptador (adapters/kasa_energy.py), las consultas (queries.py), las
herramientas nativas y el gateway (kasa.*).

Viven en un módulo hoja (sin importar nada de diego_os) para que importar una constante no arrastre todo el paquete
adapters/ (y con él un ciclo de importación: queries -> adapters -> cuadra -> charge_dates -> queries).
"""

from __future__ import annotations

from datetime import timedelta

# El contacto del Echo (bocina Alexa): el mismo alias que protege switch.py de kasa-energy. Fuente única para el
# gateway (kasa.*) y get_desk_energy. Si Diego lo renombra en la app Kasa, hay que cambiarlo aquí.
ECHO_OUTLETS = ("Alexa",)
# Frontera = primera corrida en [B, B + 450 s): absorbe la corrida de :00:31 y las de 1-4 min tarde. Es la mitad
# de la cadencia de 15 min, así que las ventanas de dos fronteras seguidas nunca se enciman.
BOUNDARY_TOLERANCE_S = 450
BOUNDARY_TOLERANCE = timedelta(seconds=BOUNDARY_TOLERANCE_S)
QUARTERS_PER_HOUR = 4
PRESENCE_UNAVAILABLE = "mac_activity_unavailable"
