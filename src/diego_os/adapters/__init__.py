"""Registry of available adapters."""

from __future__ import annotations

from .agents import AgentsAdapter
from .career_ops import CareerOpsAdapter
from .cuadra import CuadraAdapter
from .diego_money import DiegoMoneyAdapter
from .diego_money_balances import DiegoMoneyBalancesAdapter
from .fitbit import FitbitAdapter
from .kasa_energy import KasaEnergyAdapter
from .linkedin import LinkedinAdapter
from .oralb import OralBAdapter
from .routines import BedroomOpsAdapter, HidroAdapter, SmartWakeAdapter
from .tenaz import TenazAdapter
from .tivra import TivraAdapter
from .uag_canvas import UagCanvasAdapter
from .whatsapp_bot import WhatsAppBotAdapter

ADAPTERS = {
    "agents": AgentsAdapter,
    "bedroom_ops": BedroomOpsAdapter,
    "career_ops": CareerOpsAdapter,
    "cuadra": CuadraAdapter,
    "diego_money": DiegoMoneyAdapter,
    "diego_money_balances": DiegoMoneyBalancesAdapter,
    "fitbit": FitbitAdapter,
    "hidro": HidroAdapter,
    "kasa_energy": KasaEnergyAdapter,
    "linkedin": LinkedinAdapter,
    "oralb": OralBAdapter,
    "smart_wake": SmartWakeAdapter,
    "tenaz": TenazAdapter,
    "tivra": TivraAdapter,
    "uag_canvas": UagCanvasAdapter,
    "whatsapp_bot": WhatsAppBotAdapter,
}
