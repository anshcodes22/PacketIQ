import React from 'react';

export const AlertBadge = ({ level, decision }) => {
  const normLevel = (level || 'NORMAL').toUpperCase();
  
  const getColors = () => {
    switch (normLevel) {
      case 'CRITICAL':
        return 'bg-red-50 text-red-700 border-red-200 font-bold';
      case 'HIGH':
        return 'bg-orange-50 text-orange-700 border-orange-200 font-bold';
      case 'MEDIUM':
        return 'bg-amber-50 text-amber-700 border-amber-200 font-semibold';
      case 'LOW':
        return 'bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold';
      case 'NORMAL':
      default:
        return 'bg-slate-100 text-slate-700 border-slate-200 font-medium';
    }
  };

  const getDecisionColors = () => {
    return decision === 'BLOCK'
      ? 'bg-red-100 text-red-700 border-red-200 font-bold'
      : 'bg-emerald-100 text-emerald-700 border-emerald-200 font-semibold';
  };

  return (
    <div className="inline-flex items-center gap-1.5 font-mono text-xs">
      <span className={`px-2 py-0.5 rounded border text-[11px] ${getColors()}`}>
        {normLevel}
      </span>
      {decision && (
        <span className={`px-1.5 py-0.5 rounded border text-[11px] ${getDecisionColors()}`}>
          {decision}
        </span>
      )}
    </div>
  );
};
