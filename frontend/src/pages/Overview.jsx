import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { useMonitoring } from '../context/MonitoringContext';
import { flowsService, threatsService } from '../services/api';
import { StatCard } from '../components/StatCard';
import { ModeSelector } from '../components/ModeSelector';
import { TrafficThroughputChart } from '../components/TrafficThroughputChart';
import { ProtocolDistributionChart } from '../components/ProtocolDistributionChart';
import { FlowTable } from '../components/FlowTable';
import { AlertBadge } from '../components/AlertBadge';
import {
  Activity,
  AlertTriangle,
  Package,
  Share2,
  TrendingDown,
  Flame,
  ArrowUpRight
} from 'lucide-react';

export const Overview = () => {
  const { status, stats, packetLoss, activeFlows, alerts, throughputHistory } = useMonitoring();
  const [flows, setFlows] = useState([]);
  const [threatList, setThreatList] = useState([]);

  useEffect(() => {
    if (activeFlows.length > 0) {
      setFlows(activeFlows);
    } else {
      flowsService.getFlows({ limit: 10 }).then((res) => {
        setFlows(res.data.flows || []);
      }).catch(() => {});
    }

    if (alerts.length > 0) {
      setThreatList(alerts);
    } else {
      threatsService.getThreats({ limit: 5 }).then((res) => {
        setThreatList(res.data.threats || []);
      }).catch(() => {});
    }
  }, [activeFlows, alerts]);

  const appDistribution = flows.reduce((acc, f) => {
    const app = f.application || 'Unknown';
    acc[app] = (acc[app] || 0) + 1;
    return acc;
  }, {});

  const criticalThreats = (threatList || []).filter(
    (t) => (t.threat_level || t.severity || '').toUpperCase() === 'CRITICAL'
  ).length;

  return (
    <div className="space-y-6">
      <ModeSelector />

      {/* Top Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <StatCard
          title="Total Packets"
          value={stats.total_packets?.toLocaleString() || '0'}
          subtitle={`${stats.tcp_packets || 0} TCP | ${stats.udp_packets || 0} UDP`}
          icon={Package}
          color="blue"
        />

        <StatCard
          title="Active Flows"
          value={status.active_flows || flows.length}
          subtitle="Bi-directional sessions"
          icon={Share2}
          color="cyan"
        />

        <StatCard
          title="Total Threats"
          value={status.threats_detected || threatList.length}
          subtitle="AI & Rule-flagged"
          icon={AlertTriangle}
          color="amber"
        />

        <StatCard
          title="Critical Alerts"
          value={criticalThreats}
          subtitle="Immediate action required"
          icon={Flame}
          color="rose"
        />

        <StatCard
          title="Throughput"
          value={`${Number((stats.bps / 1000000).toFixed(2))} Mbps`}
          subtitle={`${Math.round(stats.pps)} packets/sec`}
          icon={Activity}
          color="emerald"
        />

        <StatCard
          title="TCP Retrans. Rate"
          value={`${Number((packetLoss.tcp_retransmission_rate || 0).toFixed(2))}%`}
          subtitle={`Severity: ${packetLoss.severity || 'NORMAL'}`}
          icon={TrendingDown}
          color={packetLoss.severity === 'NORMAL' ? 'emerald' : (packetLoss.severity === 'CRITICAL' ? 'rose' : 'amber')}
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider">Live Network Throughput</h3>
              <p className="text-xs text-slate-500">Packets/second and Bandwidth over time</p>
            </div>
            <span className="text-[11px] font-mono text-blue-600 bg-blue-50 px-2 py-0.5 rounded border border-blue-200 font-semibold">
              REAL-TIME (1s)
            </span>
          </div>
          <TrafficThroughputChart data={throughputHistory} height={260} />
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between mb-2">
            <div>
              <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider">Application Traffic</h3>
              <p className="text-xs text-slate-500">DPI Application Classification</p>
            </div>
          </div>
          <ProtocolDistributionChart data={appDistribution} height={260} />
        </div>
      </div>

      {/* Threat Alerts & Recent Flows Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Recent Alerts Feed */}
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-500" />
              Recent Security Alerts
            </h3>
            <Link to="/threats" className="text-xs text-blue-600 hover:text-blue-800 flex items-center gap-1 font-mono font-semibold">
              View All <ArrowUpRight className="w-3 h-3" />
            </Link>
          </div>

          <div className="space-y-2.5 max-h-[380px] overflow-y-auto pr-1">
            {threatList.length === 0 ? (
              <div className="p-8 text-center text-slate-400 text-xs font-mono">
                No active threats detected. All traffic patterns within benign baseline.
              </div>
            ) : (
              threatList.slice(0, 5).map((t, idx) => (
                <div key={idx} className="p-3 rounded-lg border border-slate-200 bg-slate-50/70 hover:bg-slate-100/70 transition-colors">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-slate-900">{t.attack_type || t.threat_category}</span>
                    <AlertBadge level={t.threat_level || t.severity} decision={t.decision} />
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-500 flex items-center justify-between">
                    <span>{t.src_ip} &rarr; {t.dst_ip}:{t.dst_port}</span>
                    <span className="text-amber-600 font-bold">{t.threat_score}/100</span>
                  </div>
                  {t.rationale && (
                    <p className="mt-1 text-[11px] text-slate-500 truncate">{t.rationale}</p>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        {/* Active Flows Table Preview */}
        <div className="lg:col-span-2">
          <div className="flex items-center justify-between mb-2">
            <span className="text-sm font-bold text-slate-900 uppercase tracking-wider">Observed Network Flows</span>
            <Link to="/flows" className="text-xs text-blue-600 hover:text-blue-800 flex items-center gap-1 font-mono font-semibold">
              Full Flows Table <ArrowUpRight className="w-3 h-3" />
            </Link>
          </div>
          <FlowTable flows={flows} maxRows={6} showTitle={false} />
        </div>
      </div>
    </div>
  );
};
