import axios from 'axios';

const API_ORIGIN = (import.meta.env.VITE_API_URL || '').replace(/\/+$/, '');

const api = axios.create({
  baseURL: API_ORIGIN ? `${API_ORIGIN}/api` : '/api',
  timeout: 30000,
});

export const monitoringService = {
  getInterfaces: (agentId) => api.get('/interfaces', { params: agentId ? { agent_id: agentId } : undefined }),
  getStatus: () => api.get('/monitoring/status'),
  startMonitoring: (data) => api.post('/monitoring/start', data),
  pauseMonitoring: () => api.post('/monitoring/pause'),
  resumeMonitoring: () => api.post('/monitoring/resume'),
  stopMonitoring: () => api.post('/monitoring/stop'),
};

export const pcapService = {
  uploadPcap: (formData) => api.post('/pcap/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  }),
  analyzePcap: (jobId) => api.post(`/pcap/analyze/${jobId}`),
  getJobStatus: (jobId) => api.get(`/pcap/status/${jobId}`),
  getJobResults: (jobId) => api.get(`/pcap/results/${jobId}`),
  listJobs: () => api.get('/pcap/jobs'),
};

export const statsService = {
  getStats: () => api.get('/stats'),
  getStatsHistory: () => api.get('/stats/history'),
};

export const flowsService = {
  getFlows: (params) => api.get('/flows', { params }),
  getFlowDetail: (id) => api.get(`/flows/${id}`),
};

export const threatsService = {
  getThreats: (params) => api.get('/threats', { params }),
  getThreatDetail: (id) => api.get(`/threats/${id}`),
};

export const packetLossService = {
  getPacketLoss: () => api.get('/packet-loss'),
  getHistory: (limit = 30) => api.get('/packet-loss/history', { params: { limit } }),
  getFlows: () => api.get('/packet-loss/flows'),
};

export const reportsService = {
  getDownloadUrl: (jobId, format) => `${API_ORIGIN}/api/reports/download/${jobId}/${format}`,
};

export const settingsService = {
  getSettings: () => api.get('/settings'),
  updateSettings: (data) => api.post('/settings', data),
  addRule: (rule_type, value) => api.post('/settings/rules/block', null, { params: { rule_type, value } }),
  removeRule: (rule_type, value) => api.post('/settings/rules/unblock', null, { params: { rule_type, value } }),
};

export default api;
