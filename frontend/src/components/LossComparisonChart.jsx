import React from 'react';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend } from 'recharts';

export const LossComparisonChart = ({ history = [], height = 240 }) => {
  if (!history || history.length === 0) {
    return (
      <div className="h-60 flex items-center justify-center text-slate-500 text-xs font-mono border border-slate-200 rounded-xl bg-white shadow-sm">
        Awaiting packet loss & retransmission timeline records...
      </div>
    );
  }

  const chartData = history.map((item, idx) => ({
    time: item.timestamp ? new Date(item.timestamp).toLocaleTimeString() : `#${idx + 1}`,
    retransmissions: item.tcp_retransmissions || 0,
    capture_drops: item.capture_drops !== null && item.capture_drops !== undefined ? item.capture_drops : 0,
    rate: item.retransmission_rate ? Number(item.retransmission_rate.toFixed(2)) : 0,
  }));

  return (
    <div className="w-full" style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={chartData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
          <XAxis dataKey="time" stroke="#64748B" fontSize={10} tickLine={false} />
          <YAxis stroke="#64748B" fontSize={10} tickLine={false} />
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
          <Legend wrapperStyle={{ fontSize: '11px', paddingTop: '8px' }} />
          <Bar dataKey="retransmissions" name="Estimated TCP Retransmissions" fill="#2563EB" radius={[4, 4, 0, 0]} />
          <Bar dataKey="capture_drops" name="OS Capture Drops" fill="#EF4444" radius={[4, 4, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
};
