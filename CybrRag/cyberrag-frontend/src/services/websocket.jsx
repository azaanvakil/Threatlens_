// src/services/websocket.jsx
import { API_ORIGIN } from './api';

const getWsUrl = () => {
  if (process.env.REACT_APP_WS_URL) {
    return process.env.REACT_APP_WS_URL;
  }
  const wsOrigin = API_ORIGIN.replace(/^http/, 'ws');
  return `${wsOrigin}/ws`;
};

class WebSocketService {
  constructor() {
    this.ws = null;
    this.listeners = new Map();
    this.reconnectAttempts = 0;
    this.maxReconnectAttempts = 5;
    this.reconnectTimer = null;
  }

  connect() {
    // Avoid double connections
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }

    try {
      const url = getWsUrl();
      this.ws = new WebSocket(url);

      this.ws.onopen = () => {
        this.reconnectAttempts = 0;
      };

      this.ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          const payload = data.payload !== undefined ? data.payload : data.data;
          this.notifyListeners(data.type, payload);
        } catch (e) {
          // Ignore heartbeats or non-json data
        }
      };

      this.ws.onclose = () => {
        this.reconnect();
      };

      this.ws.onerror = () => {
        this.reconnect();
      };
    } catch {
      this.reconnect();
    }
  }

  reconnect() {
    if (this.reconnectAttempts < this.maxReconnectAttempts) {
      this.reconnectAttempts++;
      if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
      this.reconnectTimer = setTimeout(() => this.connect(), 2500 * this.reconnectAttempts);
    }
  }

  subscribe(type, callback) {
    if (!this.listeners.has(type)) {
      this.listeners.set(type, []);
    }
    this.listeners.get(type).push(callback);
  }

  unsubscribe(type, callback) {
    if (this.listeners.has(type)) {
      const callbacks = this.listeners.get(type).filter(cb => cb !== callback);
      this.listeners.set(type, callbacks);
    }
  }

  notifyListeners(type, payload) {
    if (this.listeners.has(type)) {
      this.listeners.get(type).forEach(callback => {
        try {
          callback(payload);
        } catch (err) {
          console.error('[WebSocket] Listener error:', err);
        }
      });
    }
  }

  send(type, payload) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type, payload }));
    }
  }

  disconnect() {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
  }
}

const wsService = new WebSocketService();
export default wsService;
export { wsService };
