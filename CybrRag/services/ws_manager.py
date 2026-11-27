import asyncio
import json
import logging
from typing import Set, Dict, Any, Optional
from fastapi import WebSocket

logger = logging.getLogger("threatlens.ws")

# Module-level Set of active WebSocket client connections (T2-A)
_ws_clients: Set[WebSocket] = set()
_main_loop: Optional[asyncio.AbstractEventLoop] = None


def set_main_event_loop(loop: asyncio.AbstractEventLoop):
    """Register the FastAPI main event loop so sync worker threads can broadcast."""
    global _main_loop
    _main_loop = loop


async def connect_client(websocket: WebSocket):
    """Accept and track a new WebSocket connection."""
    await websocket.accept()
    _ws_clients.add(websocket)
    logger.info(f"[WebSocket] Client connected. Total active clients: {len(_ws_clients)}")


def disconnect_client(websocket: WebSocket):
    """Untrack a disconnected client."""
    _ws_clients.discard(websocket)
    logger.info(f"[WebSocket] Client disconnected. Total active clients: {len(_ws_clients)}")


async def broadcast_async(event_type: str, payload: Dict[str, Any]):
    """Send JSON-serialized event to all active WebSocket clients."""
    if not _ws_clients:
        return

    message = json.dumps({"type": event_type, "data": payload}, default=str)
    dead_clients = set()

    for ws in list(_ws_clients):
        try:
            await ws.send_text(message)
        except Exception as e:
            logger.debug(f"[WebSocket] Error sending message to client: {e}")
            dead_clients.add(ws)

    for ws in dead_clients:
        _ws_clients.discard(ws)


def broadcast(event_type: str, payload: Dict[str, Any]):
    """
    Thread-safe broadcast function callable from sync routes, background threads,
    or async tasks.
    """
    global _main_loop
    try:
        # 1. If currently inside an active running event loop in this thread
        try:
            loop = asyncio.get_running_loop()
            if loop and loop.is_running():
                asyncio.create_task(broadcast_async(event_type, payload))
                return
        except RuntimeError:
            pass

        # 2. If called from a sync thread (e.g. background scheduler), dispatch to main loop
        if _main_loop and _main_loop.is_running():
            asyncio.run_coroutine_threadsafe(broadcast_async(event_type, payload), _main_loop)
    except Exception as e:
        logger.debug(f"[WebSocket] Broadcast failed: {e}")
