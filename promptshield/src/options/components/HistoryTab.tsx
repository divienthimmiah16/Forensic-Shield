import React, { useState } from 'react';
import { ScanHistoryItem } from '../../types';
import { StorageService } from '../../services/storageService';
import { History, Search, Trash2, Download, ExternalLink, ChevronDown, ChevronUp, ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react';

interface HistoryTabProps {
  history: ScanHistoryItem[];
  onRefresh: () => void;
}

export const HistoryTab: React.FC<HistoryTabProps> = ({ history, onRefresh }) => {
  const [filterLevel, setFilterLevel] = useState<'All' | 'Green' | 'Yellow' | 'Red'>('All');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const handleClear = async () => {
    if (confirm('Are you sure you want to clear all scan history logs?')) {
      await StorageService.clearHistory();
      onRefresh();
    }
  };

  const handleExport = () => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(history, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `promptshield_scan_history_${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const filteredHistory = history.filter((item) => {
    if (filterLevel !== 'All' && item.level !== filterLevel) return false;
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      return item.domain.toLowerCase().includes(q) || item.url.toLowerCase().includes(q) || item.title.toLowerCase().includes(q);
    }
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-lg font-bold text-white flex items-center gap-2">
            <History className="w-5 h-5 text-cyber-accent" /> Security Scan Audit Logs
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Review detailed page scan history, risk levels, and identified threat vectors.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={handleExport}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 transition-all"
          >
            <Download className="w-3.5 h-3.5" /> Export JSON
          </button>
          <button
            onClick={handleClear}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 text-xs font-semibold border border-rose-500/30 transition-all"
          >
            <Trash2 className="w-3.5 h-3.5" /> Clear History
          </button>
        </div>
      </div>

      {/* Filters Bar */}
      <div className="glass-card p-4 rounded-xl border border-slate-800 flex flex-wrap items-center justify-between gap-4">
        {/* Search */}
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search domain, URL, or page title..."
            className="w-full bg-slate-900 border border-slate-700 rounded-lg pl-9 pr-3 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyber-accent"
          />
        </div>

        {/* Level Filters */}
        <div className="flex items-center gap-1.5 bg-slate-900 p-1 rounded-lg border border-slate-800">
          {(['All', 'Green', 'Yellow', 'Red'] as const).map((lvl) => (
            <button
              key={lvl}
              onClick={() => setFilterLevel(lvl)}
              className={`px-3 py-1 rounded-md text-xs font-semibold transition-all ${
                filterLevel === lvl ? 'bg-cyber-accent text-black font-bold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {lvl === 'All' ? 'All Logs' : lvl}
            </button>
          ))}
        </div>
      </div>

      {/* History Table */}
      <div className="glass-card rounded-xl border border-slate-800 overflow-hidden">
        {filteredHistory.length === 0 ? (
          <div className="text-center py-12 text-xs text-slate-500">
            No matching scan logs found in history.
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {filteredHistory.map((item) => {
              const isExpanded = expandedId === item.id;
              let levelBadge = 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30';
              let Icon = ShieldCheck;
              if (item.level === 'Yellow') {
                levelBadge = 'text-amber-400 bg-amber-500/10 border-amber-500/30';
                Icon = AlertTriangle;
              }
              if (item.level === 'Red') {
                levelBadge = 'text-rose-400 bg-rose-500/10 border-rose-500/30';
                Icon = ShieldAlert;
              }

              return (
                <div key={item.id} className="transition-colors hover:bg-slate-900/40">
                  <div
                    onClick={() => setExpandedId(isExpanded ? null : item.id)}
                    className="p-4 flex items-center justify-between cursor-pointer select-none"
                  >
                    <div className="flex items-center gap-3 overflow-hidden">
                      <Icon className="w-5 h-5 shrink-0" style={{ color: item.level === 'Red' ? '#ff1744' : item.level === 'Yellow' ? '#ffb300' : '#00e676' }} />
                      <div className="truncate">
                        <div className="font-semibold text-sm text-white truncate flex items-center gap-2">
                          {item.title || item.domain}
                          <a
                            href={item.url}
                            target="_blank"
                            rel="noreferrer"
                            onClick={(e) => e.stopPropagation()}
                            className="text-slate-500 hover:text-cyber-accent"
                          >
                            <ExternalLink className="w-3.5 h-3.5" />
                          </a>
                        </div>
                        <div className="text-xs text-slate-400 font-mono mt-0.5 flex items-center gap-3">
                          <span>{item.domain}</span>
                          <span>•</span>
                          <span>{new Date(item.timestamp).toLocaleString()}</span>
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-4 shrink-0">
                      <div className="text-right">
                        <div className={`px-2.5 py-0.5 rounded-full text-xs font-mono font-bold border inline-block ${levelBadge}`}>
                          Score {item.riskScore}/100
                        </div>
                        <div className="text-[11px] text-slate-400 mt-1">{item.threatCount} Threats Detected</div>
                      </div>
                      {isExpanded ? <ChevronUp className="w-4 h-4 text-slate-500" /> : <ChevronDown className="w-4 h-4 text-slate-500" />}
                    </div>
                  </div>

                  {/* Expanded Threat Breakdown */}
                  {isExpanded && (
                    <div className="px-5 pb-4 pt-1 bg-slate-950/60 border-t border-slate-800/60 space-y-2">
                      <div className="text-xs font-semibold text-slate-400">Identified Threat Vectors ({item.threats.length}):</div>
                      {item.threats.length === 0 ? (
                        <div className="text-xs text-emerald-400 font-mono">No threat vectors identified on this page.</div>
                      ) : (
                        <div className="space-y-1.5 max-h-48 overflow-y-auto">
                          {item.threats.map((t, idx) => (
                            <div key={idx} className="p-2 rounded bg-slate-900/80 border border-slate-800 text-xs flex items-start justify-between gap-3">
                              <div>
                                <span className="font-bold text-cyber-accent">[{t.category}]</span> {t.description}
                                <div className="font-mono text-[11px] text-slate-400 mt-0.5 font-sans">
                                  Snippet: <span className="text-sky-300 font-mono">"{t.snippet}"</span>
                                </div>
                              </div>
                              <span className="text-rose-400 font-mono font-bold text-[11px] shrink-0">+${t.scoreContribution} Score</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
