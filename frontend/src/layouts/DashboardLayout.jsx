import React, { useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  Shield,
  Activity,
  FileSearch,
  Network,
  Share2,
  AlertTriangle,
  TrendingDown,
  FileText,
  Settings,
  Radio,
  Menu,
  X
} from 'lucide-react';
import { useMonitoring } from '../context/MonitoringContext';

export const DashboardLayout = () => {
  const { status, wsConnected } = useMonitoring();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const location = useLocation();

  const navItems = [
    { name: 'Overview', path: '/', icon: Shield },
    { name: 'Live Monitoring', path: '/live', icon: Activity },
    { name: 'PCAP Analyzer', path: '/pcap', icon: FileSearch },
    { name: 'Network Traffic', path: '/traffic', icon: Network },
    { name: 'Network Flows', path: '/flows', icon: Share2 },
    { name: 'Threat Detection', path: '/threats', icon: AlertTriangle },
    { name: 'Packet Loss', path: '/packet-loss', icon: TrendingDown },
    { name: 'Reports', path: '/reports', icon: FileText },
    { name: 'Settings', path: '/settings', icon: Settings },
  ];

  return (
    <div className="flex h-screen bg-slate-50 text-slate-800 overflow-hidden">
      {/* Sidebar for Desktop */}
      <aside className="hidden lg:flex lg:flex-col w-64 border-r border-slate-200 bg-white z-20 shadow-sm">
        {/* Brand */}
        <div className="h-16 px-6 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <img src="/logo.png" alt="PacketIQ Logo" className="w-8 h-8 object-contain" />
            <span className="font-bold text-xl tracking-tight text-slate-900 block">PacketIQ</span>
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = location.pathname === item.path;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                className={`flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-xs font-semibold transition-all duration-150 ${
                  isActive
                    ? 'bg-blue-50 text-blue-600 border border-blue-200 shadow-sm'
                    : 'text-slate-600 hover:text-blue-600 hover:bg-slate-50 border border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 ${isActive ? 'text-blue-600' : 'text-slate-400'}`} />
                <span>{item.name}</span>
                {item.name === 'Threat Detection' && status.threats_detected > 0 && (
                  <span className="ml-auto px-2 py-0.5 rounded-full text-[10px] font-mono bg-red-100 text-red-600 border border-red-200 font-bold">
                    {status.threats_detected}
                  </span>
                )}
              </NavLink>
            );
          })}
        </nav>

        {/* Engine System Status Footer */}
        <div className="p-4 border-t border-slate-200 bg-slate-50">
          <div className="flex items-center justify-between mb-2">
            <span className="text-[11px] font-bold text-slate-500 uppercase tracking-wider">Engine Status</span>
            <span className={`inline-flex items-center gap-1.5 text-[10px] font-mono font-semibold ${wsConnected ? 'text-emerald-600' : 'text-red-500'}`}>
              <span className={`w-2 h-2 rounded-full ${wsConnected ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`}></span>
              {wsConnected ? 'STREAM LIVE' : 'WS OFFLINE'}
            </span>
          </div>
          <div className="text-[11px] font-mono text-slate-600 space-y-1">
            <div className="flex justify-between">
              <span>Mode:</span>
              <span className="text-slate-900 font-semibold">{status.mode}</span>
            </div>
            {status.capture_mode === 'remote' && (
              <div className="flex justify-between">
                <span>Agent:</span>
                <span className={status.agent_connected ? 'text-emerald-600 font-bold' : 'text-red-500 font-semibold'}>
                  {status.agent_connected ? (status.agent_id || 'ONLINE') : 'DISCONNECTED'}
                </span>
              </div>
            )}
            <div className="flex justify-between">
              <span>Status:</span>
              <span className={status.active ? 'text-emerald-600 font-bold' : 'text-slate-400'}>
                {status.capture_state || (status.active ? (status.is_paused ? 'PAUSED' : 'RUNNING') : 'STANDBY')}
              </span>
            </div>
            {status.target && (
              <div className="flex justify-between truncate">
                <span>Target:</span>
                <span className="text-blue-600 font-semibold truncate max-w-[120px]">{status.target}</span>
              </div>
            )}
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Top Navbar */}
        <header className="h-16 px-6 border-b border-slate-200 bg-white/90 backdrop-blur-md flex items-center justify-between z-10 shadow-sm">
          <div className="flex items-center gap-4">
            <button
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              className="lg:hidden p-2 rounded-lg bg-slate-100 text-slate-600 hover:text-slate-900"
            >
              {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider font-mono">
                Real-Time Traffic Inspection Platform
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {status.active && (
              <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-blue-50 border border-blue-200 text-blue-700 text-xs font-mono font-semibold">
                <Radio className="w-3.5 h-3.5 animate-pulse text-blue-600" />
                <span>UPTIME: {Math.floor(status.uptime_seconds)}s</span>
              </div>
            )}
          </div>
        </header>

        {/* Mobile Sidebar Dropdown */}
        {mobileMenuOpen && (
          <div className="lg:hidden bg-white border-b border-slate-200 p-4 space-y-1 z-30 shadow-md">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = location.pathname === item.path;
              return (
                <NavLink
                  key={item.path}
                  to={item.path}
                  onClick={() => setMobileMenuOpen(false)}
                  className={`flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-semibold ${
                    isActive ? 'bg-blue-50 text-blue-600 font-bold' : 'text-slate-600'
                  }`}
                >
                  <Icon className="w-4 h-4" />
                  <span>{item.name}</span>
                </NavLink>
              );
            })}
          </div>
        )}

        {/* Main Routed Page Content */}
        <main className="flex-1 overflow-y-auto p-6 lg:p-8 space-y-6 bg-slate-50">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
