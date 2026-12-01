import React, { useMemo } from 'react';
import {
  Activity,
  ArrowDownUp,
  HardDrive,
  Cpu,
  Layers,
  Zap,
  BarChart2,
  PieChart as PieChartIcon,
  ShieldCheck,
  Radio,
  Server
} from 'lucide-react';
import { useMonitoring } from '../context/MonitoringContext';
import { StatCard } from '../components/StatCard';
import { TrafficThroughputChart } from '../components/TrafficThroughputChart';
import { ProtocolDistributionChart } from '../components/ProtocolDistributionChart';
import { ModeSelector } from '../components/ModeSelector';

export const NetworkTraffic = () => {
  const { status, stats, activeFlows, throughputHistory } = useMonitoring();

  const formatBytes = (bytes) => {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  const protocolData = useMemo(() => {
    const tcp = stats.tcp_packets || 0;
    const udp = stats.udp_packets || 0;
    const other = Math.max(0, (stats.total_packets || 0) - tcp - udp);

    return [
      { name: 'TCP', value: tcp, color: '#2563EB' },
      { name: 'UDP', value: udp, color: '#6366F1' },
      { name: 'ICMP / Other', value: other, color: '#0D9488' }
    ].filter(item => item.value > 0);
  }, [stats]);

  const appDistribution = useMemo(() => {
    const counts = {};
    activeFlows.forEach((flow) => {
      const app = flow.application || 'UNKNOWN';
      counts[app] = (counts[app] || 0) + (flow.packet_count || 1);
    });

    const total = Object.values(counts).reduce((a, b) => a + b, 0) || 1;
    return Object.entries(counts)
      .map(([name, count]) => ({
        name,
        count,
        percent: ((count / total) * 100).toFixed(1)
      }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8);
  }, [activeFlows]);

  const packetBuckets = useMemo(() => {
    let small = 0, medium = 0, large = 0, jumbo = 0;
    activeFlows.forEach(f => {
      const avgSize = (f.packet_count > 0) ? (f.byte_count / f.packet_count) : 0;
      if (avgSize < 128) small += f.packet_count;
      else if (avgSize < 512) medium += f.packet_count;
      else if (avgSize < 1400) large += f.packet_count;
      else jumbo += f.packet_count;
    });
    const total = small + medium + large + jumbo || 1;
    return [
      { label: '< 128 B (Header/Control)', count: small, pct: ((small / total) * 100).toFixed(1) },
      { label: '128 - 512 B (DNS/VoIP)', count: medium, pct: ((medium / total) * 100).toFixed(1) },
      { label: '512 - 1400 B (Standard Payload)', count: large, pct: ((large / total) * 100).toFixed(1) },
      { label: '> 1400 B (Full MTU/Bulk)', count: jumbo, pct: ((jumbo / total) * 100).toFixed(1) }
    ];
  }, [activeFlows]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 flex items-center gap-2.5">
            <Activity className="w-6 h-6 text-blue-600" />
            Network Traffic Analytics
          </h1>
          <p className="text-sm text-slate-500 mt-1">
            Real-time throughput, protocol telemetry, and payload spectrum inspection.
          </p>
        </div>
        <ModeSelector />
      </div>

      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        <StatCard
          title="Total Packets"
          value={stats.total_packets?.toLocaleString() || '0'}
          subtitle="Observed wire packets"
          icon={Activity}
          color="blue"
        />
        <StatCard
          title="Total Volume"
          value={formatBytes(stats.total_bytes)}
          subtitle="Processed payload volume"
          icon={HardDrive}
          color="cyan"
        />
        <StatCard
          title="Current PPS"
          value={`${stats.pps || 0} p/s`}
          subtitle="Wire packet velocity"
          icon={Zap}
          color="purple"
        />
        <StatCard
          title="Bandwidth Rate"
          value={`${((stats.bps || 0) / 1000000).toFixed(2)} Mbps`}
          subtitle="Real-time throughput"
          icon={ArrowDownUp}
          color="emerald"
        />
        <StatCard
          title="Forwarded Packets"
          value={stats.forwarded_packets?.toLocaleString() || '0'}
          subtitle="Passed security inspection"
          icon={ShieldCheck}
          color="emerald"
        />
        <StatCard
          title="Active Flows"
          value={status.active_flows?.toLocaleString() || activeFlows.length}
          subtitle="Concurrent 5-tuples"
          icon={Layers}
          color="amber"
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
                <BarChart2 className="w-4 h-4 text-blue-600" />
                Live Throughput & Ingress Velocity
              </h2>
              <p className="text-xs text-slate-500">Streaming packets/sec and megabits/sec</p>
            </div>
            {status.active && (
              <span className="flex items-center gap-1.5 px-3 py-1 rounded-full text-[11px] font-mono bg-blue-50 text-blue-700 border border-blue-200 font-semibold">
                <Radio className="w-3 h-3 animate-pulse text-blue-600" />
                LIVE STREAM
              </span>
            )}
          </div>
          <div className="h-72">
            <TrafficThroughputChart data={throughputHistory} />
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm flex flex-col">
          <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2 mb-1">
            <PieChartIcon className="w-4 h-4 text-blue-600" />
            Transport Protocols
          </h2>
          <p className="text-xs text-slate-500 mb-4">Distribution of Layer 4 transport headers</p>
          <div className="flex-1 flex items-center justify-center min-h-[220px]">
            <ProtocolDistributionChart data={protocolData} />
          </div>
          <div className="mt-4 pt-3 border-t border-slate-200 grid grid-cols-3 gap-2 text-center">
            <div className="bg-slate-50 p-2.5 rounded-lg border border-slate-200">
              <span className="text-[10px] text-slate-500 uppercase font-mono font-bold block">TCP</span>
              <span className="text-sm font-bold text-blue-600 font-mono">
                {stats.tcp_packets?.toLocaleString() || 0}
              </span>
            </div>
            <div className="bg-slate-50 p-2.5 rounded-lg border border-slate-200">
              <span className="text-[10px] text-slate-500 uppercase font-mono font-bold block">UDP</span>
              <span className="text-sm font-bold text-indigo-600 font-mono">
                {stats.udp_packets?.toLocaleString() || 0}
              </span>
            </div>
            <div className="bg-slate-50 p-2.5 rounded-lg border border-slate-200">
              <span className="text-[10px] text-slate-500 uppercase font-mono font-bold block">Other</span>
              <span className="text-sm font-bold text-teal-600 font-mono">
                {Math.max(0, (stats.total_packets || 0) - (stats.tcp_packets || 0) - (stats.udp_packets || 0)).toLocaleString()}
              </span>
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
                <Server className="w-4 h-4 text-blue-600" />
                DPI Application Layer Classification
              </h2>
              <p className="text-xs text-slate-500">Identified protocols via SNI extraction & ML classification</p>
            </div>
            <span className="text-xs font-mono font-bold text-blue-600 bg-blue-50 px-2 py-0.5 rounded border border-blue-200">
              {appDistribution.length} Detected
            </span>
          </div>

          {appDistribution.length === 0 ? (
            <div className="text-center py-12 text-slate-400 text-sm font-mono">
              No active application flows identified yet. Start monitoring or upload a PCAP.
            </div>
          ) : (
            <div className="space-y-3">
              {appDistribution.map((app) => (
                <div key={app.name} className="space-y-1">
                  <div className="flex justify-between text-xs font-mono">
                    <span className="text-slate-800 font-semibold flex items-center gap-2">
                      <span className="w-2 h-2 rounded-full bg-blue-600"></span>
                      {app.name}
                    </span>
                    <span className="text-slate-500">
                      {app.count.toLocaleString()} packets ({app.percent}%)
                    </span>
                  </div>
                  <div className="w-full bg-slate-100 rounded-full h-2 overflow-hidden">
                    <div
                      className="bg-blue-600 h-2 rounded-full transition-all duration-300"
                      style={{ width: `${Math.min(100, Math.max(3, parseFloat(app.percent)))}%` }}
                    ></div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
                <Cpu className="w-4 h-4 text-indigo-600" />
                Packet Size Spectrum
              </h2>
              <p className="text-xs text-slate-500">Payload MTU distribution across observable sessions</p>
            </div>
          </div>

          <div className="space-y-4">
            {packetBuckets.map((bucket, idx) => (
              <div key={idx} className="bg-slate-50 border border-slate-200 rounded-lg p-3">
                <div className="flex items-center justify-between text-xs font-mono mb-1.5">
                  <span className="text-slate-800 font-semibold">{bucket.label}</span>
                  <span className="text-blue-600 font-bold">{bucket.pct}%</span>
                </div>
                <div className="w-full bg-slate-200 rounded-full h-2 overflow-hidden mb-1">
                  <div
                    className="bg-blue-600 h-2 rounded-full transition-all duration-300"
                    style={{ width: `${bucket.pct}%` }}
                  ></div>
                </div>
                <div className="text-[11px] text-slate-500 font-mono text-right">
                  {bucket.count.toLocaleString()} packets
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
