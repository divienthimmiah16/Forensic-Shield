import React from 'react';
import { ScanHistoryItem } from '../../types';
import { History, Globe } from 'lucide-react';

interface RecentScansProps {
  history: ScanHistoryItem[];
}

export const RecentScans: React.FC<RecentScansProps> = ({ history }) => {
  if (!history || history.length === 0) {
    return (
      <div className="glass-card p-3 rounded-lg border border-slate-800 text-center text-xs text-slate-500">
        No recent scans logged yet.
      </div>
    );
  }

  return (
    <div className="mt-2">
      <div className="flex items-center justify-between text-xs font-semibold text-slate-400 mb-2 px-1">
        <span className="flex items-center gap-1">
          <History className="w-3.5 h-3.5 text-cyber-accent" /> Recent Page Scans
        </span>
        <span className="text-[10px] text-slate-500 font-mono">Last {Math.min(3, history.length)}</span>
      </div>

      <div className="space-y-1.5 max-h-36 overflow-y-auto">
        {history.slice(0, 3).map((item) => {
          let badgeColor = 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30';
          if (item.level === 'Yellow') badgeColor = 'text-amber-400 bg-amber-500/10 border-amber-500/30';
          if (item.level === 'Red') badgeColor = 'text-rose-400 bg-rose-500/10 border-rose-500/30';

          return (
            <div
              key={item.id}
              className="flex items-center justify-between p-2 rounded-lg bg-slate-900/60 border border-slate-800/80 text-xs hover:border-slate-700 transition-all"
            >
              <div className="flex items-center gap-2 overflow-hidden pr-2">
                <Globe className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                <div className="truncate">
                  <div className="font-medium text-slate-200 truncate">{item.domain}</div>
                  <div className="text-[10px] text-slate-500 font-mono">
                    {new Date(item.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                  </div>
                </div>
              </div>

              <div className={`px-2 py-0.5 rounded text-[10px] font-bold font-mono border ${badgeColor}`}>
                Score {item.riskScore}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
