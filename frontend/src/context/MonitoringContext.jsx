import React, { createContext, useContext, useState, useEffect, useRef, useCallback } from 'react';
import { monitoringService, statsService, packetLossService } from '../services/api';

const MonitoringContext = createContext(null);

export const MonitoringProvider = ({ children }) => {
  const [status, setStatus] = useState({
    active: false,
    mode: 'IDLE',
    capture_mode: 'remote',
    capture_state: 'IDLE',
    target: null,
    session_id: null,
    is_paused: false,
    agent_connected: false,
    agent_id: null,
    agent_status: null,
    connected_agents: [],
    uptime_seconds: 0,
    packet_count: 0,
    active_flows: 0,
    threats_detected: 0,
    error: null,
  });

  const [stats, setStats] = useState({
    total_packets: 0,
    total_bytes: 0,
    tcp_packets: 0,
    udp_packets: 0,
    forwarded_packets: 0,
    dropped_packets: 0,
    active_flows: 0,
    pps: 0,
    bps: 0,
  });

  const [packetLoss, setPacketLoss] = useState({
    capture_source: 'LIVE',
    total_packets: 0,
    capture_drops: null,
    capture_drop_rate: null,
    tcp_segments: 0,
    tcp_retransmissions: 0,
    tcp_retransmission_rate: 0,
    tcp_sequence_gaps: 0,
    tcp_out_of_order: 0,
    severity: 'NORMAL',
    top_flows: [],
  });

  const [activeFlows, setActiveFlows] = useState([]);
  const [alerts, setAlerts] = useState([]);

  // Initialize with baseline points so graphs always render axes, grid, and timeline immediately
  const [throughputHistory, setThroughputHistory] = useState(() => {
    const init = [];
    const now = Date.now();
    for (let i = 12; i >= 0; i--) {
      init.push({
        time: new Date(now - i * 1000).toLocaleTimeString(),
        pps: 0,
        mbps: 0,
      });
    }
    return init;
  });

  const [wsConnected, setWsConnected] = useState(false);
  const wsRef = useRef(null);
  const reconnectTimeoutRef = useRef(null);

  // Fetch initial status via REST
  const refreshStatus = useCallback(async () => {
    try {
      const res = await monitoringService.getStatus();
      setStatus(res.data);
      if (!res.data.active) {
        const statsRes = await statsService.getStats();
        setStats(statsRes.data);
        const lossRes = await packetLossService.getPacketLoss();
        setPacketLoss(lossRes.data);
      }
    } catch (err) {
      console.error('Error fetching initial status:', err);
    }
  }, []);

  // WebSocket Manager with Reconnection
  const connectWebSocket = useCallback(() => {
    if (wsRef.current && (wsRef.current.readyState === WebSocket.OPEN || wsRef.current.readyState === WebSocket.CONNECTING)) {
      return;
    }

    const envWsUrl = (import.meta.env.VITE_WS_URL || '').replace(/\/+$/, '');
    const envApiUrl = (import.meta.env.VITE_API_URL || '').replace(/\/+$/, '');
    let wsUrl;
    if (envWsUrl) {
      wsUrl = `${envWsUrl}/ws/monitoring`;
    } else if (envApiUrl) {
      const wsOrigin = envApiUrl.replace(/^https:\/\//, 'wss://').replace(/^http:\/\//, 'ws://');
      wsUrl = `${wsOrigin}/ws/monitoring`;
    } else {
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      // Connect directly to backend port 8000 in dev or through origin host
      const host = (window.location.port === '5173' || window.location.port === '3000')
        ? '127.0.0.1:8000'
        : window.location.host;
      wsUrl = `${protocol}//${host}/ws/monitoring`;
    }

    try {
      const socket = new WebSocket(wsUrl);
      wsRef.current = socket;

      socket.onopen = () => {
        setWsConnected(true);
        console.log('WebSocket connected to PacketIQ Engine stream at', wsUrl);
      };

      socket.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          const type = msg.type;

          if (type === 'init') {
            if (msg.status) setStatus(msg.status);
            if (msg.stats) setStats(msg.stats);
            if (msg.packet_loss) setPacketLoss(msg.packet_loss);
          } else if (type === 'status') {
            setStatus(msg.data);
          } else if (type === 'stats') {
            setStats(msg.data);
            setThroughputHistory((prev) => {
              const nowStr = new Date().toLocaleTimeString();
              const nextItem = {
                time: nowStr,
                pps: Math.round(msg.data.pps || 0),
                mbps: Number(((msg.data.bps || 0) / 1000000).toFixed(2)),
              };
              const updated = [...prev, nextItem];
              return updated.length > 30 ? updated.slice(updated.length - 30) : updated;
            });
          } else if (type === 'packet_loss') {
            setPacketLoss(msg.data);
          } else if (type === 'flows') {
            setActiveFlows(msg.data);
          } else if (type === 'alert') {
            setAlerts((prev) => [msg.data, ...prev.slice(0, 99)]);
          } else if (type === 'error') {
            console.error('Engine error event:', msg.message);
            setStatus((prev) => ({ ...prev, error: msg.message }));
          }
        } catch (e) {
          console.error('Error parsing WebSocket message:', e);
        }
      };

      socket.onclose = () => {
        setWsConnected(false);
        wsRef.current = null;
        reconnectTimeoutRef.current = setTimeout(connectWebSocket, 3000);
      };

      socket.onerror = (err) => {
        console.warn('WebSocket connection error:', err);
        socket.close();
      };
    } catch (err) {
      console.error('Failed to create WebSocket:', err);
      reconnectTimeoutRef.current = setTimeout(connectWebSocket, 5000);
    }
  }, []);

  useEffect(() => {
    refreshStatus();
    connectWebSocket();

    const interval = setInterval(refreshStatus, 5000);

    return () => {
      clearInterval(interval);
      if (reconnectTimeoutRef.current) clearTimeout(reconnectTimeoutRef.current);
      if (wsRef.current) wsRef.current.close();
    };
  }, [connectWebSocket, refreshStatus]);

  const startMonitoring = async (params) => {
    const res = await monitoringService.startMonitoring(params);
    setStatus(res.data.session);
    return res.data;
  };

  const stopMonitoring = async () => {
    const res = await monitoringService.stopMonitoring();
    setStatus(res.data.session);
    return res.data;
  };

  const pauseMonitoring = async () => {
    const res = await monitoringService.pauseMonitoring();
    setStatus(res.data.session);
    return res.data;
  };

  const resumeMonitoring = async () => {
    const res = await monitoringService.resumeMonitoring();
    setStatus(res.data.session);
    return res.data;
  };

  return (
    <MonitoringContext.Provider
      value={{
        status,
        stats,
        packetLoss,
        activeFlows,
        alerts,
        throughputHistory,
        wsConnected,
        refreshStatus,
        startMonitoring,
        stopMonitoring,
        pauseMonitoring,
        resumeMonitoring,
      }}
    >
      {children}
    </MonitoringContext.Provider>
  );
};

export const useMonitoring = () => {
  const context = useContext(MonitoringContext);
  if (!context) {
    throw new Error('useMonitoring must be used within a MonitoringProvider');
  }
  return context;
};
