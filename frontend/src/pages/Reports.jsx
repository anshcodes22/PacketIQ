import React, { useState, useEffect } from 'react';
import {
  FileText,
  Activity,
  RefreshCw,
  HardDrive,
  FileSpreadsheet,
  FileCode
} from 'lucide-react';
import { pcapService, statsService, reportsService } from '../services/api';
import { ModeSelector } from '../components/ModeSelector';

export const Reports = () => {
  const [jobs, setJobs] = useState([]);
  const [sessions, setSessions] = useState([]);
  const [activeTab, setActiveTab] = useState('pcap');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetchReports();
  }, []);

  const fetchReports = async () => {
    try {
      setLoading(true);
      const [pcapRes, statsRes] = await Promise.all([
        pcapService.listJobs(),
        statsService.getStatsHistory(),
      ]);
      if (pcapRes.data) setJobs(pcapRes.data);
      if (statsRes.data) setSessions(statsRes.data);
    } catch (err) {
      console.error('Failed to load reports history:', err);
    } finally {
      setLoading(false);
    }
  };

  const formatBytes = (bytes) => {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 flex items-center gap-2.5">
            <FileText className="w-6 h-6 text-blue-600" />
            Inspection Reports & Audit Logs
          </h1>
          <p className="text-sm text-slate-500 mt-1">
            Export comprehensive security telemetry, packet loss metrics, and flow metadata in JSON and CSV formats.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={fetchReports}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-2 bg-white hover:bg-slate-50 text-slate-600 hover:text-slate-900 rounded-lg border border-slate-200 text-xs font-mono transition-all shadow-sm"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <ModeSelector />
        </div>
      </div>

      <div className="flex items-center gap-2 border-b border-slate-200 pb-3">
        <button
          onClick={() => setActiveTab('pcap')}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-mono font-semibold transition-all ${
            activeTab === 'pcap'
              ? 'bg-blue-600 text-white shadow-sm'
              : 'text-slate-600 hover:text-blue-600 bg-white border border-slate-200'
          }`}
        >
          <HardDrive className="w-4 h-4" />
          PCAP Analysis Reports ({jobs.length})
        </button>

        <button
          onClick={() => setActiveTab('sessions')}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-mono font-semibold transition-all ${
            activeTab === 'sessions'
              ? 'bg-blue-600 text-white shadow-sm'
              : 'text-slate-600 hover:text-blue-600 bg-white border border-slate-200'
          }`}
        >
          <Activity className="w-4 h-4" />
          Live Monitoring Sessions ({sessions.length})
        </button>
      </div>

      {activeTab === 'pcap' && (
        <div className="bg-white border border-slate-200 rounded-xl shadow-sm overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 uppercase tracking-wider">
                <tr>
                  <th className="py-3 px-4">Capture Filename</th>
                  <th className="py-3 px-3">File Size</th>
                  <th className="py-3 px-3">Status</th>
                  <th className="py-3 px-3">Packets Processed</th>
                  <th className="py-3 px-3">Analyzed Timestamp</th>
                  <th className="py-3 px-4 text-right">Download Reports</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {jobs.length === 0 ? (
                  <tr>
                    <td colSpan="6" className="py-12 text-center text-slate-400">
                      No PCAP analyses performed yet. Navigate to PCAP Analyzer to upload and process capture files.
                    </td>
                  </tr>
                ) : (
                  jobs.map((job) => (
                    <tr key={job.job_id} className="hover:bg-slate-50 transition-colors">
                      <td className="py-3 px-4">
                        <div className="font-semibold text-slate-900">{job.filename}</div>
                        <div className="text-[10px] text-slate-400">ID: {job.job_id}</div>
                      </td>
                      <td className="py-3 px-3 text-slate-700">
                        {formatBytes(job.file_size_bytes)}
                      </td>
                      <td className="py-3 px-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                            job.status === 'COMPLETED'
                              ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                              : job.status === 'PROCESSING'
                              ? 'bg-blue-50 text-blue-700 border-blue-200 animate-pulse'
                              : 'bg-red-50 text-red-700 border-red-200'
                          }`}
                        >
                          {job.status}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-900 font-semibold">
                        {job.total_packets?.toLocaleString() || '-'}
                      </td>
                      <td className="py-3 px-3 text-slate-500">
                        {job.created_at ? new Date(job.created_at).toLocaleString() : '-'}
                      </td>
                      <td className="py-3 px-4 text-right">
                        {job.status === 'COMPLETED' ? (
                          <div className="flex items-center justify-end gap-2">
                            <a
                              href={reportsService.getDownloadUrl(job.job_id, 'json')}
                              download={`packetiq_report_${job.job_id}.json`}
                              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-blue-50 hover:bg-blue-100 text-blue-700 border border-blue-200 text-[11px] font-semibold transition-all"
                            >
                              <FileCode className="w-3.5 h-3.5" />
                              JSON
                            </a>
                            <a
                              href={reportsService.getDownloadUrl(job.job_id, 'csv')}
                              download={`packetiq_report_${job.job_id}.csv`}
                              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-emerald-50 hover:bg-emerald-100 text-emerald-700 border border-emerald-200 text-[11px] font-semibold transition-all"
                            >
                              <FileSpreadsheet className="w-3.5 h-3.5" />
                              CSV
                            </a>
                          </div>
                        ) : (
                          <span className="text-slate-400 text-[11px]">Processing...</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === 'sessions' && (
        <div className="bg-white border border-slate-200 rounded-xl shadow-sm overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 uppercase tracking-wider">
                <tr>
                  <th className="py-3 px-4">Interface / Target</th>
                  <th className="py-3 px-3">Session Mode</th>
                  <th className="py-3 px-3">Packets Captured</th>
                  <th className="py-3 px-3">Payload Volume</th>
                  <th className="py-3 px-3">Retransmissions</th>
                  <th className="py-3 px-3">Started</th>
                  <th className="py-3 px-4 text-right">Session Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {sessions.length === 0 ? (
                  <tr>
                    <td colSpan="7" className="py-12 text-center text-slate-400">
                      No historical live sessions recorded. Start a live capture session in Live Monitoring.
                    </td>
                  </tr>
                ) : (
                  sessions.map((sess) => (
                    <tr key={sess.session_id} className="hover:bg-slate-50 transition-colors">
                      <td className="py-3 px-4">
                        <span className="font-semibold text-slate-900">{sess.target || 'Interface'}</span>
                        <div className="text-[10px] text-slate-400">ID: {sess.session_id}</div>
                      </td>
                      <td className="py-3 px-3">
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-100 text-blue-700 border border-slate-200">
                          {sess.mode}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-900 font-semibold">
                        {sess.total_packets?.toLocaleString() || 0}
                      </td>
                      <td className="py-3 px-3 text-slate-700">
                        {formatBytes(sess.total_bytes)}
                      </td>
                      <td className="py-3 px-3 text-amber-600 font-bold">
                        {sess.retransmission_rate ? `${sess.retransmission_rate.toFixed(1)}%` : '0.0%'}
                      </td>
                      <td className="py-3 px-3 text-slate-500">
                        {sess.started_at ? new Date(sess.started_at).toLocaleString() : '-'}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <span className="text-[11px] text-emerald-700 font-semibold">
                          Logged to DB
                        </span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
