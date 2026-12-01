import React from 'react';
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer } from 'recharts';

const COLORS = [
  '#2563EB', '#0D9488', '#6366F1', '#8B5CF6',
  '#F59E0B', '#EC4899', '#0284C7', '#10B981',
  '#EF4444', '#84CC16', '#64748B'
];

export const ProtocolDistributionChart = ({ data, height = 240 }) => {
  let chartData = [];

  if (Array.isArray(data)) {
    chartData = data.filter(item => item && Number(item.value) > 0);
  } else if (data && typeof data === 'object') {
    chartData = Object.entries(data)
      .map(([name, value]) => ({ name, value: Number(value) || 0 }))
      .filter(item => item.value > 0)
      .sort((a, b) => b.value - a.value);
  }

  if (chartData.length === 0) {
    chartData = [
      { name: 'Standby / Idle', value: 1, isStandby: true }
    ];
  }

  return (
    <div className="w-full flex flex-col items-center justify-center" style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={chartData}
            cx="50%"
            cy="50%"
            innerRadius={55}
            outerRadius={80}
            paddingAngle={chartData[0]?.isStandby ? 0 : 3}
            dataKey="value"
            isAnimationActive={false}
          >
            {chartData.map((entry, index) => (
              <Cell
                key={`cell-${index}`}
                fill={entry.isStandby ? '#E2E8F0' : (entry.color || COLORS[index % COLORS.length])}
              />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{
              backgroundColor: '#FFFFFF',
              borderColor: '#E2E8F0',
              borderRadius: '8px',
              fontSize: '12px',
              color: '#0F172A',
              boxShadow: '0 4px 6px -1px rgba(0, 0, 0, 0.1)',
            }}
            formatter={(val, name, item) => [
              item.payload?.isStandby ? 'Awaiting Traffic' : `${val} pkts`,
              name
            ]}
          />
        </PieChart>
      </ResponsiveContainer>
      <div className="flex flex-wrap justify-center gap-2 mt-1 text-[11px] max-h-16 overflow-y-auto w-full px-2">
        {chartData.filter(d => !d.isStandby).slice(0, 8).map((entry, index) => (
          <div key={entry.name} className="flex items-center gap-1.5 font-mono">
            <span
              className="w-2.5 h-2.5 rounded-full"
              style={{ backgroundColor: entry.color || COLORS[index % COLORS.length] }}
            ></span>
            <span className="text-slate-500">{entry.name}:</span>
            <span className="text-slate-900 font-semibold">{entry.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
};
