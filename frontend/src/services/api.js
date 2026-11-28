/**
 * Unified API Client for FedMalShield Ransomware Behavior Detection System.
 */

const API_BASE =
  import.meta.env.VITE_API_URL ||
  (import.meta.env.DEV
    ? '/api'
    : 'https://ransomware-behavior-detection1-back.vercel.app/api');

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
  formData.append('apk_id', String(apkId));
  formData.append('simulate_dynamic', String(Boolean(simulateDynamic)));
  return request('/apk/analyze', { method: 'POST', body: formData });
};

export const analyzeSampleApk = (sampleKey, simulateDynamic = true) => {
  const formData = new FormData();
  formData.append('simulate_dynamic', String(Boolean(simulateDynamic)));
  return request(`/apk/sample/${sampleKey}`, { method: 'POST', body: formData });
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

// 9. Ransomware Simulation (CyberLab Integration)
export const getSimulationStatus    = ()       => request('/simulation/status');
export const setupSandbox           = (count)  => request('/simulation/sandbox/setup',   { method: 'POST', body: { file_count: count } });
export const createBackup           = ()       => request('/simulation/backup/create',   { method: 'POST' });
export const restoreBackup          = ()       => request('/simulation/backup/restore',  { method: 'POST' });
export const launchAttack           = (mode, file_count) => request('/simulation/attack/launch', { method: 'POST', body: { mode, file_count } });
export const decryptFiles           = ()       => request('/simulation/attack/decrypt',  { method: 'POST' });
export const configureDefense       = (cfg)    => request('/simulation/defense/configure', { method: 'POST', body: cfg });
export const getDefenseEvents       = ()       => request('/simulation/defense/events');
export const getEntropyAnalysis     = ()       => request('/simulation/entropy');
export const runForensicAnalysis    = ()       => request('/simulation/forensics/analyze', { method: 'POST' });
export const getMemoryDump          = ()       => request('/simulation/forensics/memory-dump');
export const getKeyStatus           = ()       => request('/simulation/key/status');
export const rotateKey              = ()       => request('/simulation/key/rotate',       { method: 'POST' });
export const toggleNetwork          = ()       => request('/simulation/network/toggle',   { method: 'POST' });
export const getNetworkTraffic      = ()       => request('/simulation/network/traffic');
export const runPentestScan         = ()       => request('/simulation/pentest/scan',     { method: 'POST' });
export const exploitVuln            = (vuln_id) => request('/simulation/pentest/exploit', { method: 'POST', body: { vuln_id } });
export const getSimTimeline         = ()       => request('/simulation/timeline');
export const getSimMetrics          = ()       => request('/simulation/metrics');
