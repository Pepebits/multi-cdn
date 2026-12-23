"""Settings, one module per tab.

The tabs and their setup order are in routes/common.py (SETTINGS_TABS); "My account" is in
routes/auth.py. Every save returns to its card (?card=<id>#<id>) and the card shows the message
(_macros.card_flash)."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from . import accounts, notifications, plans, servers, switching, system

router = APIRouter()


@router.get("/ajustes")
async def ajustes(request: Request):
    return RedirectResponse(request.url_for("ajustes_cuentas"), status_code=303)


@router.get("/ajustes/operacion")
async def ajustes_operacion(request: Request):
    """Before 0.3.1: Settings → Operation, now Automatic switching (and System)."""
    return RedirectResponse(request.url_for("ajustes_cambio"), status_code=301)


# Plans before notifications: its old URL /ajustes/notificaciones/cuota would otherwise match
# /ajustes/notificaciones/{name} (the first matching route wins).
for tab in (accounts, servers, plans, notifications, switching, system):
    router.include_router(tab.router)
