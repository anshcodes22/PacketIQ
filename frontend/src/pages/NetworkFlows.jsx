import React, { useState, useMemo, useEffect } from 'react';
import {
  Share2,
  Search,
  Download,
  ShieldAlert,
  ShieldCheck,
  ArrowRight,
  X,
  RefreshCw
} from 'lucide-react';
import { useMonitoring } from '../context/MonitoringContext';
import { flowsService } from '../services/api';
import { ModeSelector } from '../components/ModeSelector';

export const NetworkFlows = () => {
  const { activeFlows } = useMonitoring();
  const [flows, setFlows] = useState([]);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState('');
  const [selectedProtocol, setSelectedProtocol] = useState('ALL');
  const [selectedApp, setSelectedApp] = useState('ALL');
  const [threatFilter, setThreatFilter] = useState('ALL');
  const [selectedFlow, setSelectedFlow] = useState(null);
  const [sortField, setSortField] = useState('packet_count');
  const [sortAsc, setSortAsc] = useState(false);

  useEffect(() => {
    if (activeFlows && activeFlows.length > 0) {
      setFlows(activeFlows);
    } else {
      fetchFlows();
    }
  }, [activeFlows]);

  const fetchFlows = async () => {
    try {
      setLoading(true);
      const res = await flowsService.getFlows({ limit: 200 });
      if (res.data && res.data.flows) {
        setFlows(res.data.flows);
      }
    } catch (err) {
      console.error('Failed to load flows:', err);
    } finally {
      setLoading(false);
    }
  };

  const filteredFlows = useMemo(() => {
    return flows.filter((f) => {
      if (search) {
        const s = search.toLowerCase();
        const match =
          f.src_ip?.toLowerCase().includes(s) ||
          f.dst_ip?.toLowerCase().includes(s) ||
          f.src_port?.toString().includes(s) ||
          f.dst_port?.toString().includes(s) ||
          f.sni?.toLowerCase().includes(s) ||
          f.application?.toLowerCase().includes(s);
        if (!match) return false;
      }

      if (selectedProtocol !== 'ALL') {
        if (f.protocol_name?.toUpperCase() !== selectedProtocol) return false;
      }

      if (selectedApp !== 'ALL') {
        if (f.application?.toUpperCase() !== selectedApp) return false;
      }

      if (threatFilter === 'SUSPICIOUS' && (f.threat_score || 0) < 50) return false;
      if (threatFilter === 'THREATS' && (f.threat_score || 0) < 70) return false;
      if (threatFilter === 'BENIGN' && (f.threat_score || 0) >= 50) return false;

      return true;
    }).sort((a, b) => {
      let valA = a[sortField] || 0;
      let valB = b[sortField] || 0;
      if (typeof valA === 'string') valA = valA.toLowerCase();
      if (typeof valB === 'string') valB = valB.toLowerCase();
      if (valA < valB) return sortAsc ? -1 : 1;
      if (valA > valB) return sortAsc ? 1 : -1;
      return 0;
    });
  }, [flows, search, selectedProtocol, selectedApp, threatFilter, sortField, sortAsc]);

  const handleSort = (field) => {
    if (sortField === field) {
      setSortAsc(!sortAsc);
    } else {
      setSortField(field);
      setSortAsc(false);
    }
  };

  const exportCSV = () => {
    if (filteredFlows.length === 0) return;
    const headers = ['FlowID', 'SrcIP', 'SrcPort', 'DstIP', 'DstPort', 'Protocol', 'Application', 'SNI', 'Packets', 'Bytes', 'ThreatScore', 'Retransmissions'];
    const rows = filteredFlows.map(f => [
      f.flow_id || '',
      f.src_ip || '',
      f.src_port || '',
      f.dst_ip || '',
      f.dst_port || '',
      f.protocol_name || '',
      f.application || '',
      `"${f.sni || ''}"`,
      f.packet_count || 0,
      f.byte_count || 0,
      f.threat_score || 0,
      f.retransmissions || 0
    ]);
    const csvContent = 'data:text/csv;charset=utf-8,' + [headers.join(','), ...rows.map(e => e.join(','))].join('\n');
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `packetiq_flows_${new Date().toISOString().slice(0, 19)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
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
            <Share2 className="w-6 h-6 text-blue-600" />
            Network Flow Explorer
          </h1>
          <p className="text-sm text-slate-500 mt-1">
            Reconstructed 5-tuple state machines, application signatures, and flow-level threat heuristics.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={fetchFlows}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-2 bg-white hover:bg-slate-50 text-slate-600 hover:text-slate-900 rounded-lg border border-slate-200 text-xs font-mono transition-all shadow-sm"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            onClick={exportCSV}
            disabled={filteredFlows.length === 0}
            className="flex items-center gap-2 px-3 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-sm transition-all disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>
          <ModeSelector />
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            placeholder="Search IP, port, SNI domain, application..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-9 pr-4 py-2 bg-slate-50 border border-slate-200 rounded-lg text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:border-blue-500 font-mono"
          />
          {search && (
            <button
              onClick={() => setSearch('')}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-500 font-mono font-medium">Proto:</span>
          <select
            value={selectedProtocol}
            onChange={(e) => setSelectedProtocol(e.target.value)}
            className="bg-slate-50 border border-slate-200 rounded-lg px-2.5 py-1.5 text-xs text-slate-800 focus:outline-none focus:border-blue-500 font-mono"
          >
            <option value="ALL">ALL PROTOCOLS</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
          </select>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-500 font-mono font-medium">App:</span>
          <select
            value={selectedApp}
            onChange={(e) => setSelectedApp(e.target.value)}
            className="bg-slate-50 border border-slate-200 rounded-lg px-2.5 py-1.5 text-xs text-slate-800 focus:outline-none focus:border-blue-500 font-mono"
          >
            <option value="ALL">ALL APPS</option>
            <option value="HTTP">HTTP</option>
            <option value="HTTPS">HTTPS / TLS</option>
            <option value="DNS">DNS</option>
            <option value="DISCORD">Discord</option>
            <option value="NETFLIX">Netflix</option>
            <option value="YOUTUBE">YouTube</option>
            <option value="UNKNOWN">Unknown</option>
          </select>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-500 font-mono font-medium">Threat:</span>
          <select
            value={threatFilter}
            onChange={(e) => setThreatFilter(e.target.value)}
            className="bg-slate-50 border border-slate-200 rounded-lg px-2.5 py-1.5 text-xs text-slate-800 focus:outline-none focus:border-blue-500 font-mono"
          >
            <option value="ALL">ALL FLOWS</option>
            <option value="SUSPICIOUS">SUSPICIOUS (≥50)</option>
            <option value="THREATS">CONFIRMED THREATS (≥70)</option>
            <option value="BENIGN">BENIGN (&lt;50)</option>
          </select>
        </div>

        <div className="ml-auto text-xs font-mono text-blue-700 bg-blue-50 border border-blue-200 px-3 py-1.5 rounded-lg font-semibold">
          Showing {filteredFlows.length} of {flows.length} flows
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl shadow-sm overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 uppercase font-mono tracking-wider select-none">
              <tr>
                <th className="py-3 px-4">5-Tuple (Source → Destination)</th>
                <th className="py-3 px-3">Protocol</th>
                <th className="py-3 px-3">Application</th>
                <th className="py-3 px-3">SNI / Domain</th>
                <th
                  className="py-3 px-3 cursor-pointer hover:text-slate-900"
                  onClick={() => handleSort('packet_count')}
                >
                  Packets {sortField === 'packet_count' && (sortAsc ? '↑' : '↓')}
                </th>
                <th
                  className="py-3 px-3 cursor-pointer hover:text-slate-900"
                  onClick={() => handleSort('byte_count')}
                >
                  Bytes {sortField === 'byte_count' && (sortAsc ? '↑' : '↓')}
                </th>
                <th
                  className="py-3 px-3 cursor-pointer hover:text-slate-900"
                  onClick={() => handleSort('threat_score')}
                >
                  Threat Score {sortField === 'threat_score' && (sortAsc ? '↑' : '↓')}
                </th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono">
              {filteredFlows.length === 0 ? (
                <tr>
                  <td colSpan="8" className="py-12 text-center text-slate-400">
                    No matching flows found. Adjust filters or initiate traffic monitoring.
                  </td>
                </tr>
              ) : (
                filteredFlows.map((flow, index) => {
                  const isThreat = (flow.threat_score || 0) >= 70;
                  const isSuspicious = (flow.threat_score || 0) >= 50 && !isThreat;

                  return (
                    <tr
                      key={flow.flow_id || index}
                      className="hover:bg-blue-50/50 transition-colors cursor-pointer"
                      onClick={() => setSelectedFlow(flow)}
                    >
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2">
                          <span className="text-slate-900 font-semibold">{flow.src_ip}</span>
                          <span className="text-slate-400">:{flow.src_port}</span>
                          <ArrowRight className="w-3 h-3 text-blue-600" />
                          <span className="text-slate-900 font-semibold">{flow.dst_ip}</span>
                          <span className="text-slate-400">:{flow.dst_port}</span>
                        </div>
                      </td>
                      <td className="py-3 px-3">
                        <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-slate-100 text-slate-700 border border-slate-200">
                          {flow.protocol_name || 'IP'}
                        </span>
                      </td>
                      <td className="py-3 px-3">
                        <span className="text-blue-600 font-bold font-sans">
                          {flow.application || 'UNKNOWN'}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-600 max-w-[160px] truncate">
                        {flow.sni || '-'}
                      </td>
                      <td className="py-3 px-3 text-slate-800 font-semibold">
                        {flow.packet_count?.toLocaleString()}
                      </td>
                      <td className="py-3 px-3 text-slate-600">
                        {formatBytes(flow.byte_count)}
                      </td>
                      <td className="py-3 px-3">
                        <div className="flex items-center gap-2">
                          <div className="w-16 bg-slate-100 rounded-full h-1.5 overflow-hidden">
                            <div
                              className={`h-1.5 rounded-full ${
                                isThreat
                                  ? 'bg-red-500'
                                  : isSuspicious
                                  ? 'bg-amber-500'
                                  : 'bg-emerald-500'
                              }`}
                              style={{ width: `${flow.threat_score || 0}%` }}
                            ></div>
                          </div>
                          <span
                            className={`text-[11px] font-bold ${
                              isThreat
                                ? 'text-red-600'
                                : isSuspicious
                                ? 'text-amber-600'
                                : 'text-emerald-600'
                            }`}
                          >
                            {flow.threat_score || 0}
                          </span>
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedFlow(flow);
                          }}
                          className="px-2.5 py-1 rounded bg-blue-50 hover:bg-blue-100 text-blue-700 border border-blue-200 text-[11px] font-semibold transition-all"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selectedFlow && (
        <div className="fixed inset-0 bg-slate-900/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-2xl max-w-2xl w-full p-6 shadow-2xl relative animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-start justify-between pb-4 border-b border-slate-200">
              <div>
                <span className="text-[10px] font-mono text-blue-600 font-bold uppercase tracking-widest block">Flow Telemetry & Inspection</span>
                <h3 className="text-lg font-bold text-slate-900 flex items-center gap-2 mt-0.5">
                  <Share2 className="w-5 h-5 text-blue-600" />
                  {selectedFlow.src_ip}:{selectedFlow.src_port} → {selectedFlow.dst_ip}:{selectedFlow.dst_port}
                </h3>
              </div>
              <button
                onClick={() => setSelectedFlow(null)}
                className="p-1 rounded-lg hover:bg-slate-100 text-slate-400 hover:text-slate-700"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="py-4 space-y-4 text-xs font-mono">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                  <span className="text-[10px] text-slate-500 font-bold block">PROTOCOL</span>
                  <span className="text-sm font-bold text-slate-900">{selectedFlow.protocol_name || 'TCP'}</span>
                </div>
                <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                  <span className="text-[10px] text-slate-500 font-bold block">APPLICATION</span>
                  <span className="text-sm font-bold text-blue-600">{selectedFlow.application || 'UNKNOWN'}</span>
                </div>
                <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                  <span className="text-[10px] text-slate-500 font-bold block">TOTAL PACKETS</span>
                  <span className="text-sm font-bold text-slate-900">{selectedFlow.packet_count?.toLocaleString()}</span>
                </div>
                <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                  <span className="text-[10px] text-slate-500 font-bold block">TOTAL BYTES</span>
                  <span className="text-sm font-bold text-slate-900">{formatBytes(selectedFlow.byte_count)}</span>
                </div>
              </div>

              <div className="bg-slate-50 p-4 rounded-lg border border-slate-200 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-900 flex items-center gap-1.5">
                    {selectedFlow.threat_score >= 70 ? (
                      <ShieldAlert className="w-4 h-4 text-red-500" />
                    ) : (
                      <ShieldCheck className="w-4 h-4 text-emerald-600" />
                    )}
                    Threat Engine Evaluation
                  </span>
                  <span
                    className={`px-2.5 py-0.5 rounded text-[11px] font-bold ${
                      selectedFlow.threat_score >= 70
                        ? 'bg-red-50 text-red-700 border border-red-200'
                        : selectedFlow.threat_score >= 50
                        ? 'bg-amber-50 text-amber-700 border border-amber-200'
                        : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                    }`}
                  >
                    SCORE: {selectedFlow.threat_score || 0} / 100
                  </span>
                </div>
                <div className="text-slate-600 text-[11px] leading-relaxed">
                  {selectedFlow.attack_type && selectedFlow.attack_type !== 'NORMAL' ? (
                    <span className="text-red-700 font-medium">
                      Flagged as <strong>{selectedFlow.attack_type}</strong>. Heuristic indicators matched packet rate variance or malicious payload signatures.
                    </span>
                  ) : (
                    <span>Traffic characteristics align with normal behavioral baselines for protocol {selectedFlow.protocol_name}.</span>
                  )}
                </div>
              </div>

              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                <span className="text-[10px] text-slate-500 font-bold block mb-1">SNI / HOSTNAME (EXTRACTED VIA DPI)</span>
                <span className="text-slate-900 select-all font-semibold">
                  {selectedFlow.sni || 'No TLS SNI or HTTP Host header captured'}
                </span>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                  <span className="text-[10px] text-slate-500 font-bold block">TCP RETRANSMISSIONS</span>
                  <span className="text-base font-bold text-amber-600">
                    {selectedFlow.retransmissions || 0}
                  </span>
                </div>
                <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                  <span className="text-[10px] text-slate-500 font-bold block">TCP SEQUENCE GAPS</span>
                  <span className="text-base font-bold text-indigo-600">
                    {selectedFlow.sequence_gaps || 0}
                  </span>
                </div>
              </div>
            </div>

            <div className="pt-4 border-t border-slate-200 flex justify-end">
              <button
                onClick={() => setSelectedFlow(null)}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-sm"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
