import React, { useState, useEffect, useCallback } from 'react';
import { useMonitoring } from '../context/MonitoringContext';
import { monitoringService } from '../services/api';
import { StatCard } from '../components/StatCard';
import { TrafficThroughputChart } from '../components/TrafficThroughputChart';
import { FlowTable } from '../components/FlowTable';
import { AlertBadge } from '../components/AlertBadge';
import {
  Play,
  Pause,
  Square,
  Activity,
  Wifi,
  Package,
  Share2,
  TrendingDown,
  AlertTriangle,
  Radio,
  Info,
  Server,
  RefreshCw,
} from 'lucide-react';

function resolveCaptureStateBadge(status, loading) {
  const isRemote = status.capture_mode !== 'local';
  const state = status.capture_state || (status.active ? (status.is_paused ? 'PAUSED' : 'RUNNING') : 'IDLE');

  if (loading || state === 'STARTING') {
    return {
      label: 'Starting Capture...',
      pillClass: 'bg-blue-50 text-blue-700 border-blue-200',
      dotClass: 'bg-blue-500 animate-pulse',
    };
  }
  if (isRemote && (!status.agent_connected || state === 'AGENT_DISCONNECTED')) {
    return {
      label: 'Agent Disconnected',
      pillClass: 'bg-red-50 text-red-700 border-red-200',
      dotClass: 'bg-red-500',
    };
  }
  if (state === 'RUNNING' || (status.active && !status.is_paused)) {
    return {
      label: 'Capture Running',
      pillClass: 'bg-emerald-50 text-emerald-700 border-emerald-200',
      dotClass: 'bg-emerald-500 animate-pulse',
    };
  }
  if (state === 'PAUSED' || status.is_paused) {
    return {
      label: 'Capture Paused',
      pillClass: 'bg-amber-50 text-amber-700 border-amber-200',
      dotClass: 'bg-amber-500',
    };
  }
  if (state === 'FAILED') {
    return {
      label: 'Capture Failed',
      pillClass: 'bg-red-50 text-red-700 border-red-200',
      dotClass: 'bg-red-500',
    };
  }
  if (state === 'STOPPED') {
    return {
      label: 'Capture Stopped',
      pillClass: 'bg-slate-100 text-slate-700 border-slate-200',
      dotClass: 'bg-slate-500',
    };
  }
  return {
    label: isRemote ? 'Agent Connected' : 'Engine Ready',
    pillClass: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    dotClass: 'bg-emerald-500',
  };
}

export const LiveMonitoring = () => {
  const {
    status,
    stats,
    packetLoss,
    activeFlows,
    alerts,
    throughputHistory,
    startMonitoring,
    stopMonitoring,
    pauseMonitoring,
    resumeMonitoring,
  } = useMonitoring();

  const [interfaces, setInterfaces] = useState([]);
  const [selectedAgentId, setSelectedAgentId] = useState('');
  const [selectedInterface, setSelectedInterface] = useState('');
  const [threatThreshold, setThreatThreshold] = useState(70);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState(null);

  const isRemote = status.capture_mode !== 'local';
  const connectedAgents = status.connected_agents || [];
  const agentOnline = !isRemote || status.agent_connected;

  const fetchInterfaces = useCallback(async (agentIdOverride) => {
    try {
      const targetAgent = agentIdOverride ?? (selectedAgentId || status.agent_id || undefined);
      const res = await monitoringService.getInterfaces(targetAgent);
      const ifaces = res.data.interfaces || [];
      setInterfaces(ifaces);

      if (ifaces.length === 0) {
        setSelectedInterface('');
      } else {
        setSelectedInterface((prev) => {
          if (prev && ifaces.some((i) => i.name === prev)) return prev;
          const primary = ifaces.find((i) => !i.is_loopback && i.is_up) || ifaces[0];
          return primary.name;
        });
      }
    } catch (err) {
      console.error('Error fetching interfaces:', err);
    }
  }, [selectedAgentId, status.agent_id]);

  useEffect(() => {
    if (!selectedAgentId && status.agent_id) {
      setSelectedAgentId(status.agent_id);
    }
  }, [status.agent_id, selectedAgentId]);

  useEffect(() => {
    fetchInterfaces();
  }, [fetchInterfaces, status.agent_connected, status.agent_id]);

  const handleStart = async () => {
    if (!selectedInterface || !agentOnline) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      await startMonitoring({
        interface: selectedInterface,
        agent_id: isRemote ? (selectedAgentId || status.agent_id || undefined) : undefined,
        threat_threshold: threatThreshold,
      });
    } catch (err) {
      setErrorMsg(
        err.response?.data?.detail ||
          'Failed to start live capture. Verify remote capture agent connectivity and CAP_NET_RAW permissions.'
      );
    } finally {
      setLoading(false);
    }
  };

  const handlePauseResume = async () => {
    setErrorMsg(null);
    try {
      if (status.is_paused) {
        await resumeMonitoring();
      } else {
        await pauseMonitoring();
      }
    } catch (err) {
      setErrorMsg(err.response?.data?.detail || 'Failed to toggle pause/resume.');
      console.error('Pause/Resume error:', err);
    }
  };

  const handleStop = async () => {
    setErrorMsg(null);
    try {
      await stopMonitoring();
    } catch (err) {
      setErrorMsg(err.response?.data?.detail || 'Failed to stop monitoring.');
      console.error('Stop error:', err);
    }
  };

  const stateBadge = resolveCaptureStateBadge(status, loading);
  const agentInfo = status.agent_status;

  return (
    <div className="space-y-6">
      {/* Control Bar Header */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-6">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-3">
              <h1 className="text-xl font-bold text-slate-900 flex items-center gap-2.5">
                <Activity className="w-5 h-5 text-blue-600" />
                Live Network Monitoring
              </h1>
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-mono font-semibold border ${stateBadge.pillClass}`}
              >
                <span className={`w-2 h-2 rounded-full ${stateBadge.dotClass}`}></span>
                {stateBadge.label}
              </span>
            </div>
            <p className="text-xs text-slate-500">
              {isRemote
                ? 'Real-time packet inspection streamed from authenticated Linux Remote Capture Agent'
                : 'Real-time packet inspection, TCP loss tracking, and AI anomaly detection directly from network interface'}
            </p>
            {isRemote && agentInfo && status.agent_connected && (
              <div className="flex flex-wrap items-center gap-3 pt-1 text-[11px] font-mono text-slate-500">
                <span className="inline-flex items-center gap-1 text-slate-700 font-semibold">
                  <Server className="w-3.5 h-3.5 text-blue-600" />
                  Agent: {agentInfo.agent_id} ({agentInfo.hostname})
                </span>
                <span>Agent State: <strong className="text-emerald-600">{agentInfo.agent_state}</strong></span>
                <span>Engine State: <strong className="text-slate-800">{agentInfo.engine_state}</strong></span>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 w-full lg:w-auto">
            {/* Capture Agent Selector (when multiple remote agents connected) */}
            {isRemote && connectedAgents.length > 1 && (
              <div className="flex items-center gap-2 bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 text-xs">
                <Server className="w-4 h-4 text-blue-600" />
                <label htmlFor="agent-select" className="text-slate-500 font-medium">Agent:</label>
                <select
                  id="agent-select"
                  disabled={status.active}
                  value={selectedAgentId || status.agent_id || ''}
                  onChange={(e) => {
                    setSelectedAgentId(e.target.value);
                    fetchInterfaces(e.target.value);
                  }}
                  className="bg-transparent text-slate-900 font-mono font-semibold focus:outline-none cursor-pointer"
                >
                  {connectedAgents.map((a) => (
                    <option key={a.agent_id} value={a.agent_id} className="bg-white text-slate-900">
                      {a.agent_id} ({a.hostname})
                    </option>
                  ))}
                </select>
              </div>
            )}

            {/* Interface Picker */}
            <div className="flex items-center gap-2 bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 text-xs">
              <Wifi className="w-4 h-4 text-blue-600" />
              <label htmlFor="iface-select" className="text-slate-500 font-medium">Interface:</label>
              <select
                id="iface-select"
                disabled={status.active || !agentOnline || interfaces.length === 0}
                value={selectedInterface}
                onChange={(e) => setSelectedInterface(e.target.value)}
                className="bg-transparent text-slate-900 font-mono font-semibold focus:outline-none cursor-pointer disabled:opacity-60"
              >
                {interfaces.length === 0 ? (
                  <option value="" className="bg-white text-slate-500">
                    {agentOnline ? 'No interfaces reported' : 'Waiting for agent...'}
                  </option>
                ) : (
                  interfaces.map((i) => (
                    <option key={i.name} value={i.name} className="bg-white text-slate-900">
                      {i.name} {i.ip ? `(${i.ip})` : ''} {i.is_loopback ? '[Loopback]' : ''}
                    </option>
                  ))
                )}
              </select>
              <button
                type="button"
                onClick={() => fetchInterfaces()}
                disabled={status.active}
                title="Refresh interfaces"
                className="p-1 text-slate-400 hover:text-blue-600 disabled:opacity-40"
              >
                <RefreshCw className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* Threshold Input */}
            <div className="flex items-center gap-2 bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 text-xs">
              <label htmlFor="threat-thresh" className="text-slate-500 font-medium">AI Threshold:</label>
              <input
                id="threat-thresh"
                type="number"
                min="10"
                max="95"
                disabled={status.active}
                value={threatThreshold}
                onChange={(e) => setThreatThreshold(Number(e.target.value))}
                className="w-12 bg-transparent text-slate-900 font-mono font-semibold focus:outline-none"
              />
            </div>

            {/* Start / Pause / Stop Buttons */}
            {!status.active ? (
              <button
                onClick={handleStart}
                disabled={loading || !selectedInterface || !agentOnline || status.capture_state === 'STARTING'}
                className="flex items-center gap-2 px-5 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-bold text-xs transition-colors shadow-md shadow-blue-500/20 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                <Play className="w-4 h-4 fill-current" />
                {loading || status.capture_state === 'STARTING' ? 'Starting...' : 'Start Monitoring'}
              </button>
            ) : (
              <div className="flex items-center gap-2">
                <button
                  onClick={handlePauseResume}
                  className="flex items-center gap-2 px-4 py-2 rounded-lg bg-amber-50 text-amber-700 border border-amber-200 hover:bg-amber-100 text-xs font-bold transition-colors"
                >
                  {status.is_paused ? <Play className="w-4 h-4" /> : <Pause className="w-4 h-4" />}
                  {status.is_paused ? 'Resume' : 'Pause'}
                </button>
                <button
                  onClick={handleStop}
                  className="flex items-center gap-2 px-4 py-2 rounded-lg bg-red-50 text-red-700 border border-red-200 hover:bg-red-100 text-xs font-bold transition-colors"
                >
                  <Square className="w-4 h-4 fill-current" />
                  Stop Monitoring
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Agent Disconnected Notice */}
        {isRemote && !status.agent_connected && (
          <div className="mt-4 p-3.5 rounded-lg bg-amber-50 border border-amber-200 text-amber-800 text-xs flex items-start gap-2.5">
            <Server className="w-4 h-4 shrink-0 mt-0.5 text-amber-600" />
            <div className="flex-1">
              <span className="font-bold block mb-0.5">Remote Capture Agent Disconnected</span>
              <span>
                No Linux capture agent is currently connected to this server. Start{' '}
                <code className="font-mono bg-white px-1.5 py-0.5 rounded border border-amber-200">
                  capture-agent/agent.py
                </code>{' '}
                on a Linux machine with network visibility and <code className="font-mono">CAP_NET_RAW</code>{' '}
                permissions to stream live interfaces and telemetry. Offline PCAP Analysis remains available.
              </span>
            </div>
          </div>
        )}

        {(errorMsg || status.error) && (
          <div className="mt-4 p-3.5 rounded-lg bg-red-50 border border-red-200 text-red-700 text-xs flex items-start gap-2.5">
            <Info className="w-4 h-4 shrink-0 mt-0.5 text-red-500" />
            <div className="flex-1">
              <span className="font-bold text-red-800 block mb-0.5">Engine Capture Error</span>
              <span>{errorMsg || status.error}</span>
              {(status.error?.includes('Permission denied') ||
                status.error?.includes('CAP_NET_RAW') ||
                errorMsg?.includes('CAP_NET_RAW')) && (
                <div className="mt-2 pt-2 border-t border-red-200 font-mono text-[11px] text-red-600">
                  <span>
                    {isRemote
                      ? 'On your Linux capture agent host, grant raw packet capture capability to the engine binary:'
                      : 'To enable live packet capture, run this command in your terminal:'}
                  </span>
                  <code className="block mt-1 bg-white p-2 rounded text-blue-700 select-all border border-blue-200 font-bold">
                    sudo setcap cap_net_raw+ep engine/build/packetiq_engine
                  </code>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Captured Packets"
          value={stats.total_packets?.toLocaleString() || '0'}
          subtitle={`TCP: ${stats.tcp_packets || 0} | UDP: ${stats.udp_packets || 0}`}
          icon={Package}
          color="blue"
        />

        <StatCard
          title="Live Flows"
          value={status.active_flows || activeFlows.length}
          subtitle="Concurrent 5-tuples"
          icon={Share2}
          color="cyan"
        />

        <StatCard
          title="Live Throughput"
          value={`${Number((stats.bps / 1000000).toFixed(2))} Mbps`}
          subtitle={`${Math.round(stats.pps)} pps`}
          icon={Activity}
          color="emerald"
        />

        <StatCard
          title="TCP Retrans. Rate"
          value={`${Number((packetLoss.tcp_retransmission_rate || 0).toFixed(2))}%`}
          subtitle={`Capture Drops: ${packetLoss.capture_drops !== null ? packetLoss.capture_drops : '0'}`}
          icon={TrendingDown}
          color={packetLoss.severity === 'NORMAL' ? 'emerald' : 'amber'}
        />
      </div>

      {/* Throughput Chart */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider">Real-Time Traffic Throughput</h3>
            <p className="text-xs text-slate-500">Streaming WebSocket telemetry updated every 1,000ms</p>
          </div>
          {status.active && (
            <div className="flex items-center gap-2 text-xs font-mono text-blue-600 font-semibold bg-blue-50 px-2.5 py-1 rounded-full border border-blue-200">
              <Radio className="w-3.5 h-3.5 animate-pulse text-blue-600" />
              <span>
                {status.is_paused ? 'PAUSED' : 'LIVE CAPTURE'}: {status.target}
                {isRemote && status.agent_id ? ` @ ${status.agent_id}` : ''}
              </span>
            </div>
          )}
        </div>
        <TrafficThroughputChart data={throughputHistory} height={240} />
      </div>

      {/* Real-time Alerts & Flows Split */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Real-Time Alerts */}
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider mb-4 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-500" />
            Live Suspicious Activities
          </h3>

          <div className="space-y-3 max-h-[420px] overflow-y-auto pr-1">
            {alerts.length === 0 ? (
              <div className="p-8 text-center text-slate-400 text-xs font-mono">
                No active threats detected. Monitoring interface {selectedInterface || 'traffic'}...
              </div>
            ) : (
              alerts.slice(0, 10).map((alert, idx) => (
                <div key={idx} className="p-3 rounded-lg border border-slate-200 bg-slate-50/70 hover:bg-slate-100/70 transition-colors">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-slate-900">{alert.attack_type || alert.threat_category}</span>
                    <AlertBadge level={alert.threat_level || alert.severity} decision={alert.decision} />
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-500 flex items-center justify-between">
                    <span>{alert.src_ip} &rarr; {alert.dst_ip}:{alert.dst_port}</span>
                    <span className="text-amber-600 font-bold">{alert.threat_score}/100</span>
                  </div>
                  {alert.rationale && (
                    <p className="mt-1 text-[11px] text-slate-500 truncate">{alert.rationale}</p>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        {/* Live Flows */}
        <div className="lg:col-span-2">
          <FlowTable flows={activeFlows} maxRows={10} showTitle={true} />
        </div>
      </div>
    </div>
  );
};
