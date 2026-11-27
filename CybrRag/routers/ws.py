from fastapi import APIRouter, WebSocket, WebSocketDisconnect
import logging
from services.ws_manager import connect_client, disconnect_client

logger = logging.getLogger("threatlens.ws")

router = APIRouter()


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """
    T2-A: Real-time WebSocket endpoint for live log events, incident alerts,
    and background correlation updates.
    """
    await connect_client(websocket)
    try:
        while True:
            # Keep connection open; clients may optionally send heartbeat pings
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text('{"type": "pong"}')
    except WebSocketDisconnect:
        disconnect_client(websocket)
    except Exception as e:
        logger.debug(f"[WebSocket] Connection dropped: {e}")
        disconnect_client(websocket)
