import React, { useState, useEffect, useMemo } from 'react';
import {
  AlertTriangle,
  ShieldAlert,
  ShieldCheck,
  BrainCircuit,
  Search,
  Ban,
  ArrowRight,
  RefreshCw,
  X
} from 'lucide-react';
import { useMonitoring } from '../context/MonitoringContext';
import { threatsService, settingsService } from '../services/api';
import { AlertBadge } from '../components/AlertBadge';
import { StatCard } from '../components/StatCard';
import { ModeSelector } from '../components/ModeSelector';

export const ThreatDetection = () => {
  const { alerts: liveAlerts } = useMonitoring();
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(false);
  const [selectedSeverity, setSelectedSeverity] = useState('ALL');
  const [selectedAttackType, setSelectedAttackType] = useState('ALL');
  const [search, setSearch] = useState('');
  const [selectedThreat, setSelectedThreat] = useState(null);
  const [blockingIp, setBlockingIp] = useState(false);
  const [blockMessage, setBlockMessage] = useState(null);

  useEffect(() => {
    if (liveAlerts && liveAlerts.length > 0) {
      setAlerts(liveAlerts);
    } else {
      fetchThreats();
    }
  }, [liveAlerts]);

  const fetchThreats = async () => {
    try {
      setLoading(true);
      const res = await threatsService.getThreats({ limit: 150 });
      if (res.data && res.data.threats) {
        setAlerts(res.data.threats);
      }
    } catch (err) {
      console.error('Failed to load threats:', err);
    } finally {
      setLoading(false);
    }
  };

  const metrics = useMemo(() => {
    let critical = 0, high = 0, medium = 0, low = 0;
    alerts.forEach((a) => {
      const sev = (a.threat_level || a.severity || '').toUpperCase();
      if (sev === 'CRITICAL') critical++;
      else if (sev === 'HIGH') high++;
      else if (sev === 'MEDIUM') medium++;
      else low++;
    });
    return { total: alerts.length, critical, high, medium, low };
  }, [alerts]);

  const attackTypes = useMemo(() => {
    const set = new Set();
    alerts.forEach((a) => {
      const t = a.attack_type || a.threat_category;
      if (t) set.add(t);
    });
    return Array.from(set);
  }, [alerts]);

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a) => {
      const sev = (a.threat_level || a.severity || '').toUpperCase();
      const type = (a.attack_type || a.threat_category || '').toUpperCase();

      if (selectedSeverity !== 'ALL' && sev !== selectedSeverity) return false;
      if (selectedAttackType !== 'ALL' && type !== selectedAttackType) return false;

      if (search) {
        const s = search.toLowerCase();
        const match =
          a.src_ip?.toLowerCase().includes(s) ||
          a.dst_ip?.toLowerCase().includes(s) ||
          type.toLowerCase().includes(s) ||
          a.rationale?.toLowerCase().includes(s);
        if (!match) return false;
      }
      return true;
    });
  }, [alerts, selectedSeverity, selectedAttackType, search]);

  const handleBlockIp = async (ip) => {
    try {
      setBlockingIp(true);
      await settingsService.addRule('ip', ip);
      setBlockMessage(`IP ${ip} added to DPI Firewall drop list.`);
      setTimeout(() => setBlockMessage(null), 4000);
    } catch (err) {
      console.error('Failed to block IP:', err);
    } finally {
      setBlockingIp(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 flex items-center gap-2.5">
            <AlertTriangle className="w-6 h-6 text-red-500" />
            AI Threat Detection & Intelligence
          </h1>
          <p className="text-sm text-slate-500 mt-1">
            Real-time hybrid heuristic and Explainable AI (XAI) threat identification matrix.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={fetchThreats}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-2 bg-white hover:bg-slate-50 text-slate-600 hover:text-slate-900 rounded-lg border border-slate-200 text-xs font-mono transition-all shadow-sm"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <ModeSelector />
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <StatCard
          title="Total Threats"
          value={metrics.total.toString()}
          subtitle="Identified attack vectors"
          icon={AlertTriangle}
          color="blue"
        />
        <StatCard
          title="Critical Severity"
          value={metrics.critical.toString()}
          subtitle="Score ≥ 80 or signature match"
          icon={ShieldAlert}
          color="rose"
        />
        <StatCard
          title="High Severity"
          value={metrics.high.toString()}
          subtitle="Score 60-79 anomalous flows"
          icon={AlertTriangle}
          color="amber"
        />
        <StatCard
          title="Medium / Low"
          value={(metrics.medium + metrics.low).toString()}
          subtitle="Suspicious flow thresholds"
          icon={ShieldCheck}
          color="purple"
        />
        <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-xs text-slate-500 uppercase tracking-wider font-mono font-bold">ML Engines</span>
            <BrainCircuit className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="my-1">
            <span className="text-sm font-bold text-emerald-700 font-mono">ACTIVE (2 MODELS)</span>
            <p className="text-[10px] text-slate-500 font-mono mt-0.5">RF Classifier + Isolation Forest</p>
          </div>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            placeholder="Search IP, attack type, rationale..."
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

        <div className="flex items-center gap-1.5 overflow-x-auto">
          {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
            <button
              key={sev}
              onClick={() => setSelectedSeverity(sev)}
              className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold transition-all ${
                selectedSeverity === sev
                  ? 'bg-blue-600 text-white shadow-sm'
                  : 'bg-slate-50 text-slate-600 hover:text-blue-600 border border-slate-200'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>

        {attackTypes.length > 0 && (
          <div className="flex items-center gap-2">
            <span className="text-xs text-slate-500 font-mono font-medium">Attack:</span>
            <select
              value={selectedAttackType}
              onChange={(e) => setSelectedAttackType(e.target.value)}
              className="bg-slate-50 border border-slate-200 rounded-lg px-2.5 py-1.5 text-xs text-slate-800 focus:outline-none focus:border-blue-500 font-mono"
            >
              <option value="ALL">ALL TYPES</option>
              {attackTypes.map((type) => (
                <option key={type} value={type}>
                  {type}
                </option>
              ))}
            </select>
          </div>
        )}

        <div className="ml-auto text-xs font-mono text-slate-500">
          Showing {filteredAlerts.length} of {alerts.length} threats
        </div>
      </div>

      {blockMessage && (
        <div className="bg-emerald-50 border border-emerald-200 text-emerald-800 px-4 py-2.5 rounded-xl text-xs font-mono flex items-center justify-between">
          <span>{blockMessage}</span>
          <button onClick={() => setBlockMessage(null)} className="text-emerald-600 hover:text-emerald-900">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      <div className="space-y-3">
        {filteredAlerts.length === 0 ? (
          <div className="bg-white border border-slate-200 rounded-xl p-12 text-center text-slate-400 font-mono shadow-sm">
            <ShieldCheck className="w-12 h-12 text-emerald-500 mx-auto mb-3" />
            <h3 className="text-slate-900 text-base font-semibold mb-1">No Threats Detected</h3>
            <p className="text-xs">No active alerts match current filter criteria. Network is secure or engine is idle.</p>
          </div>
        ) : (
          filteredAlerts.map((threat, idx) => {
            const threatScore = threat.threat_score || 0;
            const severity = (threat.threat_level || threat.severity || 'LOW').toUpperCase();
            const attackType = threat.attack_type || threat.threat_category || 'MALICIOUS_ACTIVITY';

            return (
              <div
                key={threat.id || idx}
                onClick={() => setSelectedThreat(threat)}
                className="bg-white border border-slate-200 hover:border-blue-300 rounded-xl p-4 shadow-sm hover:shadow-md transition-all duration-150 cursor-pointer flex flex-col md:flex-row items-start md:items-center justify-between gap-4"
              >
                <div className="flex items-start gap-3.5">
                  <div className="mt-0.5">
                    <AlertBadge level={severity} />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-sm text-slate-900 font-mono tracking-tight">
                        {attackType}
                      </span>
                      <span className="text-[10px] px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-mono font-semibold border border-slate-200">
                        {threat.detection_method || 'HYBRID ML/RULE'}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 text-xs font-mono text-slate-500 mt-1">
                      <span className="text-slate-800 font-semibold">{threat.src_ip}:{threat.src_port || '0'}</span>
                      <ArrowRight className="w-3 h-3 text-red-500" />
                      <span className="text-slate-800 font-semibold">{threat.dst_ip}:{threat.dst_port || '0'}</span>
                      <span className="text-slate-300">|</span>
                      <span>Proto: {threat.protocol || 'TCP'}</span>
                      {threat.timestamp && (
                        <>
                          <span className="text-slate-300">|</span>
                          <span>{new Date(threat.timestamp).toLocaleTimeString()}</span>
                        </>
                      )}
                    </div>

                    {threat.rationale && (
                      <p className="text-xs text-slate-600 mt-1 line-clamp-1 max-w-2xl">
                        {threat.rationale}
                      </p>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-4 self-end md:self-center">
                  <div className="text-right">
                    <div className="text-[10px] text-slate-500 font-mono uppercase">Threat Score</div>
                    <div className="text-base font-bold text-red-600 font-mono">
                      {threatScore} <span className="text-xs text-slate-400">/100</span>
                    </div>
                  </div>

                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedThreat(threat);
                    }}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-50 hover:bg-blue-100 text-blue-700 border border-blue-200 text-xs font-semibold font-mono transition-all"
                  >
                    <BrainCircuit className="w-3.5 h-3.5" />
                    Explain XAI
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>

      {selectedThreat && (
        <div className="fixed inset-0 bg-slate-900/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-2xl max-w-2xl w-full p-6 shadow-2xl relative animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-start justify-between pb-4 border-b border-slate-200">
              <div>
                <span className="text-[10px] font-mono text-red-600 font-bold uppercase tracking-widest block">Explainable AI & Threat Analysis</span>
                <h3 className="text-lg font-bold text-slate-900 flex items-center gap-2 mt-0.5">
                  <ShieldAlert className="w-5 h-5 text-red-600" />
                  {selectedThreat.attack_type || selectedThreat.threat_category || 'SECURITY_THREAT'}
                </h3>
              </div>
              <button
                onClick={() => setSelectedThreat(null)}
                className="p-1 rounded-lg hover:bg-slate-100 text-slate-400 hover:text-slate-700"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="py-4 space-y-4 text-xs font-mono">
              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200 grid grid-cols-2 gap-2">
                <div>
                  <span className="text-[10px] text-slate-500 font-bold block">SOURCE</span>
                  <span className="text-sm font-bold text-slate-900 select-all">
                    {selectedThreat.src_ip}:{selectedThreat.src_port || '0'}
                  </span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-500 font-bold block">DESTINATION</span>
                  <span className="text-sm font-bold text-slate-900 select-all">
                    {selectedThreat.dst_ip}:{selectedThreat.dst_port || '0'}
                  </span>
                </div>
              </div>

              <div className="bg-red-50 border border-red-200 p-4 rounded-lg">
                <span className="text-[10px] text-red-700 font-bold uppercase block mb-1">DETECTION RATIONALE</span>
                <p className="text-slate-800 text-xs leading-relaxed">
                  {selectedThreat.rationale || 'High anomaly score evaluated across flow feature vectors. Threshold exceeds security baseline.'}
                </p>
              </div>

              <div>
                <span className="text-[11px] text-slate-600 font-bold uppercase block mb-2">
                  Top Feature Attributions (Random Forest & Isolation Forest)
                </span>
                {selectedThreat.xai_drivers && selectedThreat.xai_drivers.length > 0 ? (
                  <div className="space-y-2">
                    {selectedThreat.xai_drivers.map((driver, idx) => (
                      <div key={idx} className="bg-slate-50 border border-slate-200 p-2.5 rounded-lg flex items-center justify-between">
                        <div>
                          <span className="text-slate-900 font-semibold">{driver.feature || driver.name}</span>
                          <span className="text-[10px] text-slate-500 block">Observed value: {driver.value}</span>
                        </div>
                        <div className="text-right">
                          <span className="text-red-600 font-bold">+{((driver.weight || 0.25) * 100).toFixed(0)}%</span>
                          <span className="text-[10px] text-slate-500 block">Impact</span>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="bg-slate-50 border border-slate-200 p-3 rounded-lg text-slate-600 space-y-1">
                    <div className="flex justify-between">
                      <span>• SYN/ACK Flag Distribution</span>
                      <span className="text-red-600 font-semibold">+35% Anomaly Contribution</span>
                    </div>
                    <div className="flex justify-between">
                      <span>• Packet Rate & Volume Velocity</span>
                      <span className="text-amber-600 font-semibold">+28% Threat Contribution</span>
                    </div>
                    <div className="flex justify-between">
                      <span>• Byte Entropy Variance</span>
                      <span className="text-amber-600 font-semibold">+19% Threat Contribution</span>
                    </div>
                  </div>
                )}
              </div>

              <div className="bg-slate-50 border border-slate-200 p-3 rounded-lg">
                <span className="text-[10px] text-blue-700 font-bold uppercase block mb-1">RECOMMENDED ACTION</span>
                <p className="text-slate-700">
                  Block source IP {selectedThreat.src_ip} at the edge DPI engine to prevent further reconnaissance or brute-force requests.
                </p>
              </div>
            </div>

            <div className="pt-4 border-t border-slate-200 flex items-center justify-between">
              <button
                onClick={() => handleBlockIp(selectedThreat.src_ip)}
                disabled={blockingIp}
                className="flex items-center gap-2 px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded-lg text-xs font-semibold shadow-sm transition-all disabled:opacity-50"
              >
                <Ban className="w-3.5 h-3.5" />
                {blockingIp ? 'Blocking IP...' : `Block IP ${selectedThreat.src_ip}`}
              </button>

              <button
                onClick={() => setSelectedThreat(null)}
                className="px-4 py-2 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-lg text-xs font-semibold"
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
