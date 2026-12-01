import React from 'react';
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend } from 'recharts';

export const TrafficThroughputChart = ({ data = [], height = 240 }) => {
  const chartData = (data && data.length > 0)
    ? data
    : Array.from({ length: 10 }, (_, i) => ({
        time: new Date(Date.now() - (9 - i) * 1000).toLocaleTimeString(),
        pps: 0,
        mbps: 0,
      }));

  return (
    <div className="w-full" style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={chartData} margin={{ top: 10, right: 10, left: -10, bottom: 0 }}>
          <defs>
            <linearGradient id="ppsGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#2563EB" stopOpacity={0.25} />
              <stop offset="95%" stopColor="#2563EB" stopOpacity={0.0} />
            </linearGradient>
            <linearGradient id="mbpsGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#0D9488" stopOpacity={0.25} />
              <stop offset="95%" stopColor="#0D9488" stopOpacity={0.0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
          <XAxis dataKey="time" stroke="#64748B" fontSize={10} tickLine={false} />
          <YAxis yAxisId="left" stroke="#2563EB" fontSize={10} tickLine={false} domain={[0, 'auto']} />
          <YAxis yAxisId="right" orientation="right" stroke="#0D9488" fontSize={10} tickLine={false} domain={[0, 'auto']} />
          <Tooltip
            contentStyle={{
              backgroundColor: '#FFFFFF',
              borderColor: '#E2E8F0',
              borderRadius: '8px',
              fontSize: '12px',
              color: '#0F172A',
              boxShadow: '0 4px 6px -1px rgba(0, 0, 0, 0.1)',
            }}
          />
          <Legend wrapperStyle={{ fontSize: '11px', paddingTop: '6px' }} />
          <Area
            yAxisId="left"
            type="monotone"
            dataKey="pps"
            name="Packets / Sec"
            stroke="#2563EB"
            fillOpacity={1}
            fill="url(#ppsGrad)"
            strokeWidth={2}
            isAnimationActive={false}
          />
          <Area
            yAxisId="right"
            type="monotone"
            dataKey="mbps"
            name="Throughput (Mbps)"
            stroke="#0D9488"
            fillOpacity={1}
            fill="url(#mbpsGrad)"
            strokeWidth={2}
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
};
