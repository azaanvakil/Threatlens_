// src/services/api.jsx
import axios from 'axios';

// Use environment variable, Render backend in production, or localhost in development
const API_BASE_URL = process.env.REACT_APP_API_BASE_URL || 
  (process.env.NODE_ENV === 'production' 
    ? 'https://threatlens-backend-elq7.onrender.com/api/v1' 
    : 'http://127.0.0.1:8001/api/v1');
export const API_ORIGIN = API_BASE_URL.replace(/\/api\/v1\/?$/, '');

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 10000,
});

export const getApiErrorMessage = (error, fallback = 'Something went wrong.') => {
  const detail = error?.response?.data?.detail;

  if (typeof detail === 'string' && detail.trim()) {
    return detail;
  }

  if (Array.isArray(detail) && detail.length > 0) {
    return detail
      .map((item) => {
        if (typeof item === 'string') return item;
        if (item?.msg && item?.loc) {
          const loc = Array.isArray(item.loc) ? item.loc.join(' > ') : item.loc;
          return `${loc}: ${item.msg}`;
        }
        if (item?.msg) return item.msg;
        return null;
      })
      .filter(Boolean)
      .join(' | ') || fallback;
  }

  if (detail && typeof detail === 'object') {
    if (detail.msg) return detail.msg;
    try {
      return JSON.stringify(detail);
    } catch {
      return fallback;
    }
  }

  const message = error?.response?.data?.message || error?.message;
  return typeof message === 'string' && message.trim() ? message : fallback;
};

// Request interceptor: attach bearer token
api.interceptors.request.use(request => {
  const token = localStorage.getItem('token');
  if (token) {
    request.headers.Authorization = `Bearer ${token}`;
  }
  return request;
});

// Response interceptor: handle 401 token refresh automatically (H2)
api.interceptors.response.use(
  response => response,
  async error => {
    const originalRequest = error.config;
    
    // Check if 401 Unauthorized and not already retried
    if (
      error.response?.status === 401 && 
      originalRequest && 
      !originalRequest._retry &&
      !originalRequest.url?.includes('/auth/login') &&
      !originalRequest.url?.includes('/auth/refresh')
    ) {
      originalRequest._retry = true;
      const refreshToken = localStorage.getItem('refresh_token');

      if (refreshToken) {
        try {
          const res = await axios.post(`${API_BASE_URL}/auth/refresh`, {
            refresh_token: refreshToken,
          });
          const newToken = res.data.access_token;
          localStorage.setItem('token', newToken);
          if (res.data.refresh_token) {
            localStorage.setItem('refresh_token', res.data.refresh_token);
          }
          originalRequest.headers.Authorization = `Bearer ${newToken}`;
          return api(originalRequest);
        } catch (refreshErr) {
          localStorage.removeItem('token');
          localStorage.removeItem('refresh_token');
          localStorage.removeItem('user');
          if (window.location.pathname !== '/login') {
            window.location.href = '/login';
          }
          return Promise.reject(refreshErr);
        }
      } else {
        localStorage.removeItem('token');
        localStorage.removeItem('refresh_token');
        localStorage.removeItem('user');
        if (window.location.pathname !== '/login') {
          window.location.href = '/login';
        }
      }
    }

    return Promise.reject(error);
  }
);

export const analyzeLog = async (logText) => {
  try {
    const response = await api.post('/analysis/analyze', { log: logText });
    return response.data;
  } catch (error) {
    console.error('Analysis failed:', error);
    throw error;
  }
};

export const parseLog = async (logText) => {
  try {
    const response = await api.post('/logs/parse', { log: logText });
    return response.data;
  } catch (error) {
    console.error('Parse failed:', error);
    throw error;
  }
};

export const getMitreTechnique = async (techId) => {
  try {
    const response = await api.get(`/mitre/technique/${techId}`);
    return response.data;
  } catch (error) {
    console.error('MITRE fetch failed:', error);
    throw error;
  }
};

export default api;
