/**
 * Unified API Client for FedMalShield Ransomware Behavior Detection System.
 */

const API_BASE = '/api';

export const getAuthToken = () => localStorage.getItem('fedmal_token');
export const setAuthToken = (token) => localStorage.setItem('fedmal_token', token);
export const removeAuthToken = () => localStorage.removeItem('fedmal_token');

export const getCurrentUser = () => {
  const user = localStorage.getItem('fedmal_user');
  try {
    return user ? JSON.parse(user) : null;
  } catch {
    return null;
  }
};

export const setCurrentUser = (user) => localStorage.setItem('fedmal_user', JSON.stringify(user));

const request = async (endpoint, options = {}) => {
  const headers = options.headers || {};
  const token = getAuthToken();
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  // Handle FormData vs JSON
  if (!(options.body instanceof FormData) && options.body && typeof options.body === 'object') {
    headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(options.body);
  }

  options.headers = headers;

  try {
    const res = await fetch(`${API_BASE}${endpoint}`, options);
    if (!res.ok) {
      const errorData = await res.json().catch(() => ({}));
      throw new Error(errorData.detail || `Request failed with status ${res.status}`);
    }
    return await res.json();
  } catch (err) {
    console.error(`API Error [${endpoint}]:`, err);
    throw err;
  }
};

// 1. Authentication
export const login = (username, password) => request('/auth/login', { method: 'POST', body: { username, password } });
export const register = (data) => request('/auth/register', { method: 'POST', body: data });

// 2. APK Analysis
export const uploadApk = (file) => {
  const formData = new FormData();
  formData.append('file', file);
  return request('/apk/upload', { method: 'POST', body: formData });
};

export const analyzeApk = (apkId, simulateDynamic = true) => {
  const formData = new FormData();
  formData.append('apk_id', apkId);
  formData.append('simulate_dynamic', simulateDynamic);
  return request('/apk/analyze', { method: 'POST', body: formData });
};

export const getApkHistory = () => request('/apk/history');
export const getApkResult = (id) => request(`/apk/result/${id}`);

// 3. Behavior Analysis
export const getBehaviorDetail = (id) => request(`/behavior/${id}`);
export const analyzeCustomBehavior = (data) => request('/behavior/analyze', { method: 'POST', body: data });

// 4. Federated Learning
export const startFederatedTraining = (params) => request('/federated/start', { method: 'POST', body: params });
export const getFederatedStatus = () => request('/federated/status');
export const getMarketplaceClients = () => request('/federated/clients');
export const getFederatedRounds = () => request('/federated/rounds');
export const getFederatedPerformance = () => request('/federated/performance');

// 5. Threat Intelligence
export const submitThreatIntelligence = (data) => request('/threat-intelligence', { method: 'POST', body: data });
export const getThreatIntelligenceFeed = (params = {}) => {
  const query = new URLSearchParams(params).toString();
  return request(`/threat-intelligence${query ? `?${query}` : ''}`);
};
export const getThreatDetail = (id) => request(`/threat-intelligence/${id}`);

// 6. Machine Learning Models
export const trainModels = (family = 'baselines') => request('/model/train', { method: 'POST', body: { model_family: family } });
export const getModelPerformance = () => request('/model/performance');
export const predictApk = (id) => request(`/model/predict/${id}`);

// 7. Forensic Reports
export const getReportsList = () => request('/reports');
export const getReportMetadata = (id) => request(`/reports/${id}`);
export const getReportDownloadUrl = (id) => `${API_BASE}/reports/download/${id}`;

// 8. System Diagnostics
export const getSystemHealth = () => request('/health');
