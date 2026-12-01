import React, { useState, useEffect } from 'react';
import {
  Settings as SettingsIcon,
  Shield,
  Ban,
  Cpu,
  TrendingDown,
  Save,
  RotateCcw,
  Plus,
  CheckCircle,
  X
} from 'lucide-react';
import { settingsService } from '../services/api';
import { ModeSelector } from '../components/ModeSelector';

export const Settings = () => {
  const [settings, setSettings] = useState({
    threat_threshold: 70,
    worker_threads: 4,
    stats_interval_sec: 1,
    loss_warning_threshold_pct: 3.0,
    loss_critical_threshold_pct: 8.0,
    blocked_ips: [],
    blocked_domains: [],
    blocked_apps: [],
    blocked_ports: [],
  });

  const [loading, setLoading] = useState(false);
  const [saveSuccess, setSaveSuccess] = useState(false);
  const [newIp, setNewIp] = useState('');
  const [newDomain, setNewDomain] = useState('');

  useEffect(() => {
    fetchSettings();
  }, []);

  const fetchSettings = async () => {
    try {
      setLoading(true);
      const res = await settingsService.getSettings();
      if (res.data) setSettings(res.data);
    } catch (err) {
      console.error('Failed to load settings:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleSave = async () => {
    try {
      setLoading(true);
      await settingsService.updateSettings(settings);
      setSaveSuccess(true);
      setTimeout(() => setSaveSuccess(false), 3000);
    } catch (err) {
      console.error('Failed to save settings:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleReset = () => {
    setSettings({
      threat_threshold: 70,
      worker_threads: 4,
      stats_interval_sec: 1,
      loss_warning_threshold_pct: 3.0,
      loss_critical_threshold_pct: 8.0,
      blocked_ips: [],
      blocked_domains: [],
      blocked_apps: [],
      blocked_ports: [],
    });
  };

  const addIp = () => {
    if (!newIp.trim()) return;
    if (!settings.blocked_ips.includes(newIp.trim())) {
      setSettings(prev => ({ ...prev, blocked_ips: [...prev.blocked_ips, newIp.trim()] }));
    }
    setNewIp('');
  };

  const removeIp = (ip) => {
    setSettings(prev => ({ ...prev, blocked_ips: prev.blocked_ips.filter(i => i !== ip) }));
  };

  const addDomain = () => {
    if (!newDomain.trim()) return;
    if (!settings.blocked_domains.includes(newDomain.trim())) {
      setSettings(prev => ({ ...prev, blocked_domains: [...prev.blocked_domains, newDomain.trim()] }));
    }
    setNewDomain('');
  };

  const removeDomain = (domain) => {
    setSettings(prev => ({ ...prev, blocked_domains: prev.blocked_domains.filter(d => d !== domain) }));
  };

  const toggleAppBlock = (appName) => {
    setSettings(prev => {
      const exists = prev.blocked_apps.includes(appName);
      return {
        ...prev,
        blocked_apps: exists
          ? prev.blocked_apps.filter(a => a !== appName)
          : [...prev.blocked_apps, appName]
      };
    });
  };

  const availableApps = ['DISCORD', 'NETFLIX', 'YOUTUBE', 'BITTORRENT', 'STEAM', 'TIKTOK', 'TELEGRAM'];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 flex items-center gap-2.5">
            <SettingsIcon className="w-6 h-6 text-blue-600" />
            System & Engine Configuration
          </h1>
          <p className="text-sm text-slate-500 mt-1">
            Configure C++ DPI worker threads, threat scoring thresholds, and deep packet filtering rules.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={handleReset}
            className="flex items-center gap-2 px-3 py-2 bg-white hover:bg-slate-50 text-slate-600 hover:text-slate-900 rounded-lg border border-slate-200 text-xs font-mono transition-all shadow-sm"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset Defaults
          </button>
          <button
            onClick={handleSave}
            disabled={loading}
            className="flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-sm transition-all disabled:opacity-50"
          >
            <Save className="w-3.5 h-3.5" />
            Save Configuration
          </button>
          <ModeSelector />
        </div>
      </div>

      {saveSuccess && (
        <div className="bg-emerald-50 border border-emerald-200 text-emerald-800 px-4 py-3 rounded-xl text-xs font-mono flex items-center gap-2">
          <CheckCircle className="w-4 h-4 text-emerald-600" />
          Settings successfully saved and applied to DPI Engine.
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-4">
          <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
            <Shield className="w-4 h-4 text-blue-600" />
            Threat Scoring & Alerting Threshold
          </h2>
          <p className="text-xs text-slate-500">
            Combined heuristic and ML anomaly score required to generate a high-priority security alert.
          </p>

          <div className="space-y-2 pt-2">
            <div className="flex justify-between items-center text-xs font-mono">
              <span className="text-slate-500">Current Threshold:</span>
              <span className="text-base font-bold text-blue-600 font-mono">
                {settings.threat_threshold} / 100
              </span>
            </div>
            <input
              type="range"
              min="10"
              max="95"
              step="5"
              value={settings.threat_threshold}
              onChange={(e) => setSettings({ ...settings, threat_threshold: parseInt(e.target.value) })}
              className="w-full accent-blue-600 cursor-pointer"
            />
            <div className="flex justify-between text-[10px] font-mono text-slate-500">
              <span>More Sensitive (10)</span>
              <span>Balanced (70)</span>
              <span>Strict / Critical Only (95)</span>
            </div>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-4">
          <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-indigo-600" />
            C++ DPI Engine Workers & Interval
          </h2>
          <p className="text-xs text-slate-500">
            Multithreading and ring buffer processing concurrency for deep packet inspection.
          </p>

          <div className="grid grid-cols-2 gap-4 pt-1 font-mono text-xs">
            <div>
              <label className="text-slate-500 font-bold block mb-1">WORKER THREADS</label>
              <select
                value={settings.worker_threads}
                onChange={(e) => setSettings({ ...settings, worker_threads: parseInt(e.target.value) })}
                className="w-full bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 text-slate-900 focus:outline-none focus:border-blue-500"
              >
                <option value={1}>1 Core (Single-Threaded)</option>
                <option value={2}>2 Cores</option>
                <option value={4}>4 Cores (Recommended)</option>
                <option value={8}>8 Cores</option>
                <option value={16}>16 Cores (High Throughput)</option>
              </select>
            </div>

            <div>
              <label className="text-slate-500 font-bold block mb-1">STATS TELEMETRY INTERVAL</label>
              <select
                value={settings.stats_interval_sec}
                onChange={(e) => setSettings({ ...settings, stats_interval_sec: parseInt(e.target.value) })}
                className="w-full bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 text-slate-900 focus:outline-none focus:border-blue-500"
              >
                <option value={1}>1 Second (Real-Time)</option>
                <option value={2}>2 Seconds</option>
                <option value={5}>5 Seconds</option>
              </select>
            </div>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-4 lg:col-span-2">
          <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
            <TrendingDown className="w-4 h-4 text-amber-600" />
            Packet Loss Severity Thresholds
          </h2>
          <p className="text-xs text-slate-500">
            Configure TCP retransmission rate (%) thresholds that trigger elevated channel health warnings.
          </p>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-mono text-xs">
            <div className="bg-slate-50 p-4 rounded-lg border border-slate-200 space-y-2">
              <div className="flex justify-between items-center">
                <span className="text-amber-700 font-semibold">ELEVATED WARNING THRESHOLD</span>
                <span className="font-bold text-slate-900">{settings.loss_warning_threshold_pct}%</span>
              </div>
              <input
                type="range"
                min="0.5"
                max="10"
                step="0.5"
                value={settings.loss_warning_threshold_pct}
                onChange={(e) => setSettings({ ...settings, loss_warning_threshold_pct: parseFloat(e.target.value) })}
                className="w-full accent-amber-600 cursor-pointer"
              />
            </div>

            <div className="bg-slate-50 p-4 rounded-lg border border-slate-200 space-y-2">
              <div className="flex justify-between items-center">
                <span className="text-red-700 font-semibold">CRITICAL PACKET LOSS THRESHOLD</span>
                <span className="font-bold text-slate-900">{settings.loss_critical_threshold_pct}%</span>
              </div>
              <input
                type="range"
                min="3.0"
                max="25"
                step="0.5"
                value={settings.loss_critical_threshold_pct}
                onChange={(e) => setSettings({ ...settings, loss_critical_threshold_pct: parseFloat(e.target.value) })}
                className="w-full accent-red-600 cursor-pointer"
              />
            </div>
          </div>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-6">
        <div>
          <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
            <Ban className="w-4 h-4 text-red-600" />
            DPI Firewall & Filtering Policy Rules
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            In-engine packet drop enforcement by IP, Domain (SNI), Port, or Layer 7 Application.
          </p>
        </div>

        <div className="space-y-3 font-mono text-xs">
          <span className="text-slate-600 font-bold uppercase block">1. IP ADDRESS BLACKLIST</span>
          <div className="flex gap-2">
            <input
              type="text"
              placeholder="e.g. 192.168.1.150"
              value={newIp}
              onChange={(e) => setNewIp(e.target.value)}
              className="flex-1 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 text-slate-900 focus:outline-none focus:border-blue-500"
            />
            <button
              onClick={addIp}
              className="px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded-lg flex items-center gap-1.5 font-semibold shadow-sm"
            >
              <Plus className="w-3.5 h-3.5" />
              Add IP
            </button>
          </div>

          <div className="flex flex-wrap gap-2 pt-1">
            {settings.blocked_ips.length === 0 ? (
              <span className="text-slate-400 text-[11px]">No IP addresses currently blocked.</span>
            ) : (
              settings.blocked_ips.map((ip) => (
                <span
                  key={ip}
                  className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-red-50 border border-red-200 text-red-700 text-xs font-semibold"
                >
                  {ip}
                  <button onClick={() => removeIp(ip)} className="hover:text-red-900">
                    <X className="w-3 h-3" />
                  </button>
                </span>
              ))
            )}
          </div>
        </div>

        <div className="space-y-3 font-mono text-xs pt-4 border-t border-slate-200">
          <span className="text-slate-600 font-bold uppercase block">2. DOMAIN / SNI BLACKLIST</span>
          <div className="flex gap-2">
            <input
              type="text"
              placeholder="e.g. malicious-c2.net"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
              className="flex-1 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 text-slate-900 focus:outline-none focus:border-blue-500"
            />
            <button
              onClick={addDomain}
              className="px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded-lg flex items-center gap-1.5 font-semibold shadow-sm"
            >
              <Plus className="w-3.5 h-3.5" />
              Add Domain
            </button>
          </div>

          <div className="flex flex-wrap gap-2 pt-1">
            {settings.blocked_domains.length === 0 ? (
              <span className="text-slate-400 text-[11px]">No domains currently blacklisted.</span>
            ) : (
              settings.blocked_domains.map((dom) => (
                <span
                  key={dom}
                  className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-red-50 border border-red-200 text-red-700 text-xs font-semibold"
                >
                  {dom}
                  <button onClick={() => removeDomain(dom)} className="hover:text-red-900">
                    <X className="w-3 h-3" />
                  </button>
                </span>
              ))
            )}
          </div>
        </div>

        <div className="space-y-3 font-mono text-xs pt-4 border-t border-slate-200">
          <span className="text-slate-600 font-bold uppercase block">3. APPLICATION LAYER BLOCKING</span>
          <div className="flex flex-wrap gap-2.5">
            {availableApps.map((app) => {
              const isBlocked = settings.blocked_apps.includes(app);
              return (
                <button
                  key={app}
                  onClick={() => toggleAppBlock(app)}
                  className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold border transition-all ${
                    isBlocked
                      ? 'bg-red-50 text-red-700 border-red-200 line-through'
                      : 'bg-slate-50 hover:bg-blue-50 text-slate-700 hover:text-blue-700 border-slate-200'
                  }`}
                >
                  {app}
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};
