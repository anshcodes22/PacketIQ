import React, { useState, useEffect } from 'react';
import { pcapService, reportsService } from '../services/api';
import { StatCard } from '../components/StatCard';
import { ProtocolDistributionChart } from '../components/ProtocolDistributionChart';
import { FlowTable } from '../components/FlowTable';
import { AlertBadge } from '../components/AlertBadge';
import {
  UploadCloud,
  Play,
  Download,
  AlertTriangle,
  Package,
  Share2,
  TrendingDown,
  AlertCircle,
  FileText
} from 'lucide-react';

export const PcapAnalyzer = () => {
  const [file, setFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [currentJob, setCurrentJob] = useState(null);
  const [results, setResults] = useState(null);
  const [recentJobs, setRecentJobs] = useState([]);
  const [errorMsg, setErrorMsg] = useState(null);

  const fetchRecentJobs = async () => {
    try {
      const res = await pcapService.listJobs();
      setRecentJobs(res.data || []);
    } catch (e) {
      console.error('Error fetching jobs:', e);
    }
  };

  useEffect(() => {
    fetchRecentJobs();
  }, []);

  const handleFileChange = (e) => {
    const selected = e.target.files[0];
    if (selected) {
      if (!selected.name.endsWith('.pcap') && !selected.name.endsWith('.pcapng')) {
        setErrorMsg('Invalid file format. Please upload a .pcap or .pcapng network capture.');
        return;
      }
      setFile(selected);
      setErrorMsg(null);
      setResults(null);
    }
  };

  const handleUploadAndAnalyze = async () => {
    if (!file) return;
    setUploading(true);
    setErrorMsg(null);
    try {
      const formData = new FormData();
      formData.append('file', file);
      const uploadRes = await pcapService.uploadPcap(formData);
      const jobId = uploadRes.data.job_id;

      setUploading(false);
      setAnalyzing(true);
      await pcapService.analyzePcap(jobId);

      const pollInterval = setInterval(async () => {
        try {
          const statusRes = await pcapService.getJobStatus(jobId);
          setCurrentJob(statusRes.data);

          if (statusRes.data.status === 'COMPLETED') {
            clearInterval(pollInterval);
            setAnalyzing(false);
            const resultsRes = await pcapService.getJobResults(jobId);
            setResults(resultsRes.data);
            fetchRecentJobs();
          } else if (statusRes.data.status === 'FAILED') {
            clearInterval(pollInterval);
            setAnalyzing(false);
            setErrorMsg(statusRes.data.error_message || 'Analysis failed');
          }
        } catch (pollErr) {
          clearInterval(pollInterval);
          setAnalyzing(false);
          console.error(pollErr);
        }
      }, 1000);
    } catch (err) {
      setUploading(false);
      setAnalyzing(false);
      setErrorMsg(err.response?.data?.detail || 'Failed to upload PCAP file.');
    }
  };

  const loadPastJobResults = async (jobId) => {
    try {
      const statusRes = await pcapService.getJobStatus(jobId);
      setCurrentJob(statusRes.data);
      const resultsRes = await pcapService.getJobResults(jobId);
      setResults(resultsRes.data);
    } catch (e) {
      console.error(e);
    }
  };

  return (
    <div className="space-y-6">
      {/* Upload & Controls Panel */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-6">
          <div className="space-y-1">
            <h1 className="text-xl font-bold text-slate-900 flex items-center gap-2.5">
              <FileText className="w-5 h-5 text-blue-600" />
              Offline PCAP Capture Analyzer
            </h1>
            <p className="text-xs text-slate-500">
              Deep flow inspection, AI threat scoring, and TCP packet loss estimation on captured PCAP/PCAPNG files
            </p>
          </div>

          <div className="flex items-center gap-3 w-full lg:w-auto">
            <label className="flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-50 hover:bg-slate-100 border border-slate-200 text-xs font-semibold cursor-pointer text-slate-700 transition-colors">
              <UploadCloud className="w-4 h-4 text-blue-600" />
              <span>{file ? file.name : 'Select PCAP File'}</span>
              <input
                type="file"
                accept=".pcap,.pcapng"
                onChange={handleFileChange}
                className="hidden"
              />
            </label>

            <button
              onClick={handleUploadAndAnalyze}
              disabled={!file || uploading || analyzing}
              className="flex items-center gap-2 px-5 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-bold text-xs transition-colors shadow-md shadow-blue-500/20 disabled:opacity-50"
            >
              <Play className="w-4 h-4 fill-current" />
              {uploading ? 'Uploading...' : (analyzing ? 'Analyzing...' : 'Start Analysis')}
            </button>
          </div>
        </div>

        {errorMsg && (
          <div className="mt-4 p-3 rounded-lg bg-red-50 border border-red-200 text-red-700 text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}

        {/* Progress Bar when Analyzing */}
        {analyzing && currentJob && (
          <div className="mt-5 space-y-2">
            <div className="flex justify-between text-xs font-mono">
              <span className="text-slate-500 font-medium">Processing with C++ DPI Multi-Threaded Engine...</span>
              <span className="text-blue-600 font-bold">{Math.round(currentJob.progress_percentage || 50)}%</span>
            </div>
            <div className="w-full h-2 rounded-full bg-slate-100 overflow-hidden">
              <div
                className="h-full bg-blue-600 transition-all duration-300"
                style={{ width: `${currentJob.progress_percentage || 50}%` }}
              ></div>
            </div>
          </div>
        )}
      </div>

      {/* Analysis Results View */}
      {results && (
        <div className="space-y-6">
          {/* Summary Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard
              title="Packets Processed"
              value={results.summary?.total_packets?.toLocaleString() || results.flows?.length || 0}
              subtitle="Total network packets in capture"
              icon={Package}
              color="blue"
            />

            <StatCard
              title="Identified Flows"
              value={results.flows?.length || 0}
              subtitle="Bidirectional 5-tuple conversations"
              icon={Share2}
              color="cyan"
            />

            <StatCard
              title="Threats Detected"
              value={results.alerts_count || results.alerts?.length || 0}
              subtitle="Flagged by AI & rule signatures"
              icon={AlertTriangle}
              color="rose"
            />

            <StatCard
              title="TCP Retrans. Rate"
              value={`${Number((results.packet_loss?.tcp_retransmission_rate || 0).toFixed(2))}%`}
              subtitle="Estimated network retransmission"
              icon={TrendingDown}
              color={results.packet_loss?.severity === 'NORMAL' ? 'emerald' : 'amber'}
            />
          </div>

          {/* Download Reports & Loss Policy Banner */}
          <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm flex flex-col sm:flex-row items-center justify-between gap-4">
            <div className="text-xs text-slate-600">
              <span className="font-bold text-slate-800">Capture Drop Note:</span> OS kernel buffer drops are{' '}
              <span className="text-amber-600 font-mono font-bold">N/A</span> for offline PCAP captures (passive file has no kernel drops recorded).
            </div>

            {currentJob && (
              <div className="flex items-center gap-2">
                <a
                  href={reportsService.getDownloadUrl(currentJob.job_id, 'json')}
                  download
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-50 border border-slate-200 hover:bg-blue-50 text-xs font-mono text-blue-700 font-semibold"
                >
                  <Download className="w-3.5 h-3.5" />
                  JSON Report
                </a>
                <a
                  href={reportsService.getDownloadUrl(currentJob.job_id, 'csv')}
                  download
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-50 border border-slate-200 hover:bg-emerald-50 text-xs font-mono text-emerald-700 font-semibold"
                >
                  <Download className="w-3.5 h-3.5" />
                  CSV Report
                </a>
              </div>
            )}
          </div>

          {/* Application Breakdown & Threats Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider mb-2">Protocol Distribution</h3>
              <ProtocolDistributionChart data={results.app_distribution} height={240} />
            </div>

            <div className="lg:col-span-2 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider mb-3">Detected Threats & Anomalies</h3>
              <div className="space-y-2 max-h-[260px] overflow-y-auto pr-1">
                {(results.alerts || []).length === 0 ? (
                  <div className="p-8 text-center text-slate-400 text-xs font-mono">
                    No malicious anomalies detected in this PCAP file.
                  </div>
                ) : (
                  results.alerts.map((alert, idx) => (
                    <div key={idx} className="p-3 rounded-lg border border-slate-200 bg-slate-50/70 flex items-center justify-between">
                      <div>
                        <div className="font-mono text-xs font-bold text-slate-900">{alert.attack_type || alert.threat_category}</div>
                        <div className="text-[11px] font-mono text-slate-500">{alert.src_ip} &rarr; {alert.dst_ip}:{alert.dst_port}</div>
                      </div>
                      <div className="flex items-center gap-3">
                        <span className="text-xs font-mono font-bold text-amber-600">{alert.threat_score}/100</span>
                        <AlertBadge level={alert.threat_level || alert.severity} decision={alert.decision} />
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* Detailed Flows Table */}
          <FlowTable flows={results.flows || []} maxRows={25} showTitle={true} />
        </div>
      )}

      {/* Recent Analysis Jobs List */}
      {!results && recentJobs.length > 0 && (
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-3">Previous PCAP Analysis Jobs</h3>
          <div className="divide-y divide-slate-100 font-mono text-xs">
            {recentJobs.slice(0, 5).map((j) => (
              <div key={j.job_id} className="py-2.5 flex items-center justify-between hover:bg-slate-50 px-2 rounded">
                <div>
                  <span className="text-slate-900 font-semibold">{j.filename}</span>
                  <span className="text-slate-500 text-[11px] ml-2">({(j.file_size_bytes / 1024).toFixed(1)} KB)</span>
                </div>
                <div className="flex items-center gap-3">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${j.status === 'COMPLETED' ? 'bg-emerald-50 text-emerald-700 border border-emerald-200' : 'bg-slate-100 text-slate-700'}`}>
                    {j.status}
                  </span>
                  {j.status === 'COMPLETED' && (
                    <button
                      onClick={() => loadPastJobResults(j.job_id)}
                      className="text-blue-600 hover:text-blue-800 font-sans text-xs font-semibold underline"
                    >
                      View Results
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
