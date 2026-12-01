import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { MonitoringProvider } from './context/MonitoringContext';
import { DashboardLayout } from './layouts/DashboardLayout';

// Pages
import { Overview } from './pages/Overview';
import { LiveMonitoring } from './pages/LiveMonitoring';
import { PcapAnalyzer } from './pages/PcapAnalyzer';
import { NetworkTraffic } from './pages/NetworkTraffic';
import { NetworkFlows } from './pages/NetworkFlows';
import { ThreatDetection } from './pages/ThreatDetection';
import { PacketLoss } from './pages/PacketLoss';
import { Reports } from './pages/Reports';
import { Settings } from './pages/Settings';

export default function App() {
  return (
    <BrowserRouter>
      <MonitoringProvider>
        <Routes>
          <Route path="/" element={<DashboardLayout />}>
            <Route index element={<Overview />} />
            <Route path="live" element={<LiveMonitoring />} />
            <Route path="pcap" element={<PcapAnalyzer />} />
            <Route path="traffic" element={<NetworkTraffic />} />
            <Route path="flows" element={<NetworkFlows />} />
            <Route path="threats" element={<ThreatDetection />} />
            <Route path="packet-loss" element={<PacketLoss />} />
            <Route path="reports" element={<Reports />} />
            <Route path="settings" element={<Settings />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </MonitoringProvider>
    </BrowserRouter>
  );
}
