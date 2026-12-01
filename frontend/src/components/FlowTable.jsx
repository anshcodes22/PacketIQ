import React, { useState } from 'react';
import { AlertBadge } from './AlertBadge';
import { Globe, Server, ArrowRight, X } from 'lucide-react';

export const FlowTable = ({ flows = [], maxRows = 50, showTitle = true }) => {
  const [selectedFlow, setSelectedFlow] = useState(null);

  if (!flows || flows.length === 0) {
    return (
      <div className="p-8 text-center text-slate-500 text-sm border border-slate-200 rounded-xl bg-white shadow-sm">
        No network flows observed yet.
      </div>
    );
  }

  return (
    <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
      {showTitle && (
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between bg-slate-50">
          <span className="text-xs font-bold uppercase tracking-wider text-slate-600">Active Flows ({flows.length})</span>
        </div>
      )}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 text-slate-500 uppercase tracking-wider font-mono border-b border-slate-200">
            <tr>
              <th className="px-4 py-3">Flow ID</th>
              <th className="px-4 py-3">Source & Destination</th>
              <th className="px-4 py-3">Proto</th>
              <th className="px-4 py-3">Application</th>
              <th className="px-4 py-3">Packets / Bytes</th>
              <th className="px-4 py-3">Threat</th>
              <th className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 font-mono">
            {flows.slice(0, maxRows).map((flow, idx) => (
              <tr
                key={flow.flow_id || idx}
                onClick={() => setSelectedFlow(flow)}
                className="hover:bg-blue-50/50 cursor-pointer transition-colors"
              >
                <td className="px-4 py-3 text-slate-500">#{flow.flow_id || idx + 1}</td>
                <td className="px-4 py-3">
                  <div className="flex items-center gap-1.5 font-medium text-slate-900">
                    <span>{flow.src_ip}:{flow.src_port}</span>
                    <ArrowRight className="w-3 h-3 text-slate-400" />
                    <span>{flow.dst_ip}:{flow.dst_port}</span>
                  </div>
                  {flow.sni && (
                    <div className="text-[11px] text-blue-600 truncate max-w-[200px] flex items-center gap-1 mt-0.5">
                      <Globe className="w-2.5 h-2.5" />
                      {flow.sni}
                    </div>
                  )}
                </td>
                <td className="px-4 py-3">
                  <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-semibold text-[10px] border border-slate-200">
                    {flow.protocol_name || (flow.protocol === 6 ? 'TCP' : 'UDP')}
                  </span>
                </td>
                <td className="px-4 py-3 text-slate-900 font-sans font-semibold">
                  {flow.application || 'Unknown'}
                </td>
                <td className="px-4 py-3 text-slate-500">
                  <div className="font-semibold text-slate-700">{flow.total_packets || (flow.packets_in + flow.packets_out)} pkts</div>
                  <div className="text-[10px] text-slate-400">{((flow.total_bytes || flow.bytes_in + flow.bytes_out) / 1024).toFixed(1)} KB</div>
                </td>
                <td className="px-4 py-3">
                  <AlertBadge level={flow.threat_level} decision={flow.state === 'BLOCKED' ? 'BLOCK' : null} />
                </td>
                <td className="px-4 py-3 text-right">
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedFlow(flow);
                    }}
                    className="text-blue-600 hover:text-blue-800 text-[11px] font-sans font-semibold underline"
                  >
                    Inspect
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Detail Modal */}
      {selectedFlow && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/60 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl space-y-4 animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-base font-bold text-slate-900 flex items-center gap-2">
                <Server className="w-5 h-5 text-blue-600" />
                Flow #{selectedFlow.flow_id} Details
              </h3>
              <button
                onClick={() => setSelectedFlow(null)}
                className="text-slate-400 hover:text-slate-700 text-base font-bold"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs font-mono">
              <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                <span className="text-slate-500 block text-[10px] uppercase font-bold">Source IP:Port</span>
                <span className="text-slate-900 font-semibold">{selectedFlow.src_ip}:{selectedFlow.src_port}</span>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                <span className="text-slate-500 block text-[10px] uppercase font-bold">Destination IP:Port</span>
                <span className="text-slate-900 font-semibold">{selectedFlow.dst_ip}:{selectedFlow.dst_port}</span>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                <span className="text-slate-500 block text-[10px] uppercase font-bold">Protocol</span>
                <span className="text-slate-900 font-semibold">{selectedFlow.protocol_name} ({selectedFlow.protocol})</span>
              </div>
              <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                <span className="text-slate-500 block text-[10px] uppercase font-bold">Application</span>
                <span className="text-blue-600 font-semibold">{selectedFlow.application}</span>
              </div>
              {selectedFlow.sni && (
                <div className="col-span-2 p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <span className="text-slate-500 block text-[10px] uppercase font-bold">TLS SNI / Host Header</span>
                  <span className="text-slate-900 font-semibold select-all">{selectedFlow.sni}</span>
                </div>
              )}
            </div>

            <div className="p-4 rounded-xl border border-slate-200 bg-slate-50 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-600">Threat Intelligence:</span>
                <AlertBadge level={selectedFlow.threat_level} decision={selectedFlow.state === 'BLOCKED' ? 'BLOCK' : 'ALLOW'} />
              </div>
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-600">Threat Score:</span>
                <span className="font-mono font-bold text-slate-900">{selectedFlow.threat_score}/100</span>
              </div>
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-600">Attack Classification:</span>
                <span className="font-mono font-bold text-amber-600">{selectedFlow.attack_type || 'BENIGN'}</span>
              </div>
              {selectedFlow.rationale && (
                <p className="text-[11px] text-slate-500 pt-2 border-t border-slate-200 italic">
                  Rationale: {selectedFlow.rationale}
                </p>
              )}
            </div>

            <button
              onClick={() => setSelectedFlow(null)}
              className="w-full py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold shadow-sm transition-all"
            >
              Close
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
