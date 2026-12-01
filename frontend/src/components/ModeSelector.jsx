import React from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { Activity, FileText } from 'lucide-react';
import { useMonitoring } from '../context/MonitoringContext';

export const ModeSelector = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const { status } = useMonitoring();

  return (
    <div className="bg-white border border-slate-200 rounded-xl p-3 shadow-sm flex flex-col sm:flex-row items-center justify-between gap-4">
      <div className="flex items-center gap-3">
        <span className="text-xs uppercase font-bold tracking-wider text-slate-500">Operating Mode:</span>
        <div className="flex items-center gap-2">
          {status.active ? (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
              {status.mode} ACTIVE {status.target && `(${status.target})`}
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium bg-slate-100 text-slate-600 border border-slate-200">
              <span className="w-2 h-2 rounded-full bg-slate-400"></span>
              STANDBY
            </span>
          )}
        </div>
      </div>

      <div className="flex items-center gap-2 w-full sm:w-auto">
        <button
          onClick={() => navigate('/live')}
          className={`flex-1 sm:flex-none flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all duration-150 ${
            location.pathname === '/live'
              ? 'bg-blue-600 text-white shadow-sm shadow-blue-500/20'
              : 'bg-slate-50 text-slate-700 hover:text-blue-600 hover:bg-blue-50 border border-slate-200'
          }`}
        >
          <Activity className="w-4 h-4" />
          Live Network Monitoring
        </button>

        <button
          onClick={() => navigate('/pcap')}
          className={`flex-1 sm:flex-none flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all duration-150 ${
            location.pathname === '/pcap'
              ? 'bg-blue-600 text-white shadow-sm shadow-blue-500/20'
              : 'bg-slate-50 text-slate-700 hover:text-blue-600 hover:bg-blue-50 border border-slate-200'
          }`}
        >
          <FileText className="w-4 h-4" />
          PCAP File Analysis
        </button>
      </div>
    </div>
  );
};
