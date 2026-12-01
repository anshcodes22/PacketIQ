import React from 'react';

export const StatCard = ({ title, value, subtitle, icon: Icon, color = 'blue', trend }) => {
  const colorMap = {
    blue: 'text-blue-600 bg-blue-50/70 border-blue-100',
    cyan: 'text-sky-600 bg-sky-50/70 border-sky-100',
    emerald: 'text-emerald-600 bg-emerald-50/70 border-emerald-100',
    amber: 'text-amber-600 bg-amber-50/70 border-amber-100',
    rose: 'text-rose-600 bg-rose-50/70 border-rose-100',
    purple: 'text-indigo-600 bg-indigo-50/70 border-indigo-100',
  };

  const badgeStyle = colorMap[color] || colorMap.blue;

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm hover:shadow-md transition-all duration-200">
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">{title}</span>
        {Icon && (
          <div className={`p-2 rounded-lg border ${badgeStyle}`}>
            <Icon className="w-4 h-4" />
          </div>
        )}
      </div>
      <div className="mt-3 flex items-baseline justify-between">
        <div className="text-2xl font-bold font-mono tracking-tight text-slate-900">{value}</div>
        {trend && (
          <span className="text-xs font-medium text-slate-500 font-mono">{trend}</span>
        )}
      </div>
      {subtitle && (
        <p className="mt-1 text-xs text-slate-500 truncate">{subtitle}</p>
      )}
    </div>
  );
};
