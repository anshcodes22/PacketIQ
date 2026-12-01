import React, { useState, useEffect } from 'react';
import {
  TrendingDown,
  AlertCircle,
  ShieldAlert,
  ShieldCheck,
  Info,
  Server,
  Activity,
  Layers,
  ArrowRight,
  RefreshCw,
  Clock
} from 'lucide-react';
import { useMonitoring } from '../context/MonitoringContext';
import { packetLossService } from '../services/api';
import { StatCard } from '../components/StatCard';
import { LossComparisonChart } from '../components/LossComparisonChart';
import { ModeSelector } from '../components/ModeSelector';

export const PacketLoss = () => {
  const { packetLoss, status } = useMonitoring();
  const [history, setHistory] = useState([]);
  const [topFlows, setTopFlows] = useState([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetchHistory();
  }, []);

  const fetchHistory = async () => {
    try {
      setLoading(true);
      const [histRes, flowsRes] = await Promise.all([
        packetLossService.getHistory(30),
        packetLossService.getFlows(),
      ]);
      if (histRes.data) setHistory(histRes.data);
      if (flowsRes.data && flowsRes.data.flows) setTopFlows(flowsRes.data.flows);
    } catch (err) {
      console.error('Failed to load packet loss details:', err);
    } finally {
      setLoading(false);
    }
  };

  const isOffline = packetLoss.capture_source === 'PCAP' || status.mode === 'PCAP';
  const retransmissionRate = packetLoss.tcp_retransmission_rate || 0;
  const captureDropRate = packetLoss.capture_drop_rate;
  const severity = packetLoss.severity || 'NORMAL';

  const getSeverityBadge = (sev) => {
    switch (sev) {
      case 'CRITICAL':
        return 'bg-red-50 text-red-700 border-red-200';
      case 'HIGH':
        return 'bg-orange-50 text-orange-700 border-orange-200';
      case 'ELEVATED':
        return 'bg-amber-50 text-amber-700 border-amber-200';
      default:
        return 'bg-emerald-50 text-emerald-700 border-emerald-200';
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 flex items-center gap-2.5">
            <TrendingDown className="w-6 h-6 text-blue-600" />
            Packet Loss & Quality Telemetry
          </h1>
          <p className="text-sm text-slate-500 mt-1">
            Strict differentiation between host capture buffer drops and observable network-level TCP retransmissions.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={fetchHistory}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-2 bg-white hover:bg-slate-50 text-slate-600 hover:text-slate-900 rounded-lg border border-slate-200 text-xs font-mono transition-all shadow-sm"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <ModeSelector />
        </div>
      </div>

      <div className="bg-blue-50 border border-blue-200 rounded-xl p-4.5 shadow-sm">
        <div className="flex items-start gap-3">
          <Info className="w-5 h-5 text-blue-600 shrink-0 mt-0.5" />
          <div className="text-xs leading-relaxed space-y-1">
            <h4 className="font-bold text-slate-900 uppercase tracking-wider font-mono">
              Measurement Methodology & Technical Distinction
            </h4>
            <p className="text-slate-700">
              <strong className="text-blue-700">A. Host Capture Drops:</strong> Packets discarded by OS kernel sockets/buffers before reaching PacketIQ. Directly queried from <code className="text-blue-700 bg-white px-1 py-0.5 rounded border border-blue-200 font-bold">PACKET_STATISTICS</code> on Linux raw sockets. In PCAP mode, this is <span className="text-amber-700 font-mono font-bold">N/A</span> because offline capture headers do not record kernel ring drops.
            </p>
            <p className="text-slate-700">
              <strong className="text-indigo-700">B. Estimated Network Loss:</strong> Derived passively from TCP sliding window sequence analysis. Retransmitted sequence intervals and sequence number gaps indicate probable upstream packet loss or re-ordering.
            </p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Total Packets"
          value={packetLoss.total_packets?.toLocaleString() || '0'}
          subtitle={`Source: ${packetLoss.capture_source || 'LIVE'}`}
          icon={Activity}
          color="blue"
        />

        <StatCard
          title="Capture Drop Rate"
          value={
            isOffline || captureDropRate === null
              ? 'N/A'
              : `${captureDropRate.toFixed(2)}%`
          }
          subtitle={
            isOffline || packetLoss.capture_drops === null
              ? 'N/A for offline PCAPs'
              : `${packetLoss.capture_drops.toLocaleString()} kernel buffer drops`
          }
          icon={Server}
          color={captureDropRate > 1 ? 'rose' : 'emerald'}
        />

        <StatCard
          title="TCP Retransmissions"
          value={`${retransmissionRate.toFixed(2)}%`}
          subtitle={`${packetLoss.tcp_retransmissions?.toLocaleString() || 0} of ${packetLoss.tcp_segments?.toLocaleString() || 0} TCP segments`}
          icon={TrendingDown}
          color={retransmissionRate > 5 ? 'rose' : retransmissionRate > 2 ? 'amber' : 'emerald'}
        />

        <StatCard
          title="Sequence Gaps"
          value={packetLoss.tcp_sequence_gaps?.toLocaleString() || '0'}
          subtitle={`${packetLoss.tcp_out_of_order || 0} out-of-order segments`}
          icon={AlertCircle}
          color="purple"
        />
      </div>

      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm flex flex-col md:flex-row items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-slate-50 flex items-center justify-center border border-slate-200">
            {severity === 'NORMAL' ? (
              <ShieldCheck className="w-5 h-5 text-emerald-600" />
            ) : (
              <ShieldAlert className="w-5 h-5 text-red-600" />
            )}
          </div>
          <div>
            <div className="text-xs text-slate-500 uppercase font-mono font-bold">Channel Health Classification</div>
            <div className="flex items-center gap-2 mt-0.5">
              <span className="text-base font-bold text-slate-900 font-mono">Overall Loss Severity:</span>
              <span className={`px-2.5 py-0.5 rounded text-xs font-bold font-mono border ${getSeverityBadge(severity)}`}>
                {severity}
              </span>
            </div>
          </div>
        </div>

        <div className="text-xs font-mono text-slate-500 text-right">
          <div>Thresholds: Normal (&lt;1%) | Elevated (1-3%) | High (3-8%) | Critical (&gt;8%)</div>
          <div className="text-[11px] text-blue-600 font-semibold mt-0.5">Calculated continuously across observed TCP sessions</div>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
              <Clock className="w-4 h-4 text-blue-600" />
              Loss Rate Trends Over Time
            </h2>
            <p className="text-xs text-slate-500">
              Historical timeline of TCP Retransmission Rate (%) vs OS Capture Drops (%)
            </p>
          </div>
        </div>

        <div className="h-72">
          <LossComparisonChart
            history={
              history.length > 0
                ? history
                : [
                    {
                      timestamp: new Date().toLocaleTimeString(),
                      retransmission_rate: retransmissionRate,
                      capture_drop_rate: captureDropRate || 0,
                    },
                  ]
            }
          />
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl shadow-sm overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex items-center justify-between bg-slate-50">
          <div>
            <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
              <Layers className="w-4 h-4 text-blue-600" />
              Flows Experiencing Retransmissions or Sequence Gaps
            </h2>
            <p className="text-xs text-slate-500">
              Individual 5-tuples prioritized by segment retransmission volume
            </p>
          </div>
          <span className="text-xs font-mono text-blue-700 bg-blue-50 px-2.5 py-1 rounded border border-blue-200 font-bold">
            {topFlows.length} Flows Identified
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 uppercase tracking-wider">
              <tr>
                <th className="py-3 px-4">Flow 5-Tuple (Src → Dst)</th>
                <th className="py-3 px-3">Protocol</th>
                <th className="py-3 px-3">Total Packets</th>
                <th className="py-3 px-3">Retransmissions</th>
                <th className="py-3 px-3">Sequence Gaps</th>
                <th className="py-3 px-3">Estimated Loss Rate</th>
                <th className="py-3 px-4 text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {topFlows.length === 0 ? (
                <tr>
                  <td colSpan="7" className="py-12 text-center text-slate-400">
                    No TCP retransmissions or packet drops detected in observed flows.
                  </td>
                </tr>
              ) : (
                topFlows.map((flow, idx) => {
                  const lossPct =
                    flow.packet_count > 0
                      ? ((flow.retransmissions / flow.packet_count) * 100).toFixed(1)
                      : '0.0';
                  const isHigh = parseFloat(lossPct) > 5;

                  return (
                    <tr key={idx} className="hover:bg-blue-50/50 transition-colors">
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2 text-slate-900 font-semibold">
                          <span>{flow.src_ip}:{flow.src_port}</span>
                          <ArrowRight className="w-3 h-3 text-blue-600" />
                          <span>{flow.dst_ip}:{flow.dst_port}</span>
                        </div>
                      </td>
                      <td className="py-3 px-3">
                        <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-slate-100 text-slate-700 border border-slate-200">
                          {flow.protocol_name || 'TCP'}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-800">
                        {flow.packet_count?.toLocaleString()}
                      </td>
                      <td className="py-3 px-3 text-amber-600 font-bold">
                        {flow.retransmissions?.toLocaleString()}
                      </td>
                      <td className="py-3 px-3 text-indigo-600 font-bold">
                        {flow.sequence_gaps?.toLocaleString() || 0}
                      </td>
                      <td className="py-3 px-3 text-slate-900 font-bold">
                        {lossPct}%
                      </td>
                      <td className="py-3 px-4 text-right">
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-bold border ${
                            isHigh
                              ? 'bg-red-50 text-red-700 border-red-200'
                              : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                          }`}
                        >
                          {isHigh ? 'UNSTABLE' : 'HEALTHY'}
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-4.5 space-y-2 shadow-sm">
          <h4 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <Server className="w-4 h-4 text-blue-600" />
            Resolving OS Kernel Capture Drops
          </h4>
          <p className="text-xs text-slate-600 leading-relaxed">
            If OS capture drops are observed on live interfaces, the kernel packet buffer is filling faster than PacketIQ user-space processes it. To resolve:
          </p>
          <ul className="text-xs font-mono text-slate-700 space-y-1 pl-4 list-disc">
            <li>Increase socket receive buffer: <code className="text-blue-700 bg-slate-50 px-1 rounded border border-slate-200">sysctl -w net.core.rmem_max=26214400</code></li>
            <li>Increase NIC ring descriptors: <code className="text-blue-700 bg-slate-50 px-1 rounded border border-slate-200">ethtool -G eth0 rx 4096</code></li>
            <li>Allocate additional worker threads in Engine Settings.</li>
          </ul>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4.5 space-y-2 shadow-sm">
          <h4 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <TrendingDown className="w-4 h-4 text-indigo-600" />
            Analyzing Upstream Network Loss
          </h4>
          <p className="text-xs text-slate-600 leading-relaxed">
            High TCP retransmissions with low host buffer drops indicate congestion, route flapping, or physical layer degradation along the network path:
          </p>
          <ul className="text-xs font-mono text-slate-700 space-y-1 pl-4 list-disc">
            <li>Check for MTU blackholes or PMTU discovery drops on router hops.</li>
            <li>Investigate Wi-Fi RSSI degradation and channel interference.</li>
            <li>Inspect TCP Congestion Window (CWND) collapse in high latency flows.</li>
          </ul>
        </div>
      </div>
    </div>
  );
};
