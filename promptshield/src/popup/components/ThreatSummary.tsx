import React from 'react';
import { DetectionResult } from '../../types';
import { EyeOff, AlertOctagon, Code, Sparkles } from 'lucide-react';

interface ThreatSummaryProps {
  result: DetectionResult;
}

export const ThreatSummary: React.FC<ThreatSummaryProps> = ({ result }) => {
  return (
    <div className="grid grid-cols-2 gap-2 my-3">
      <div className="glass-card p-2.5 rounded-lg border border-slate-800/80">
        <div className="flex items-center gap-1.5 text-slate-400 text-[11px] mb-1">
          <EyeOff className="w-3.5 h-3.5 text-amber-400" />
          <span>Hidden Content</span>
        </div>
        <div className="text-lg font-bold font-mono text-white">
          {result.hiddenElementsCount}
        </div>
      </div>

      <div className="glass-card p-2.5 rounded-lg border border-slate-800/80">
        <div className="flex items-center gap-1.5 text-slate-400 text-[11px] mb-1">
          <AlertOctagon className="w-3.5 h-3.5 text-rose-400" />
          <span>Injections</span>
        </div>
        <div className="text-lg font-bold font-mono text-white">
          {result.injectionPromptsCount}
        </div>
      </div>

      <div className="glass-card p-2.5 rounded-lg border border-slate-800/80">
        <div className="flex items-center gap-1.5 text-slate-400 text-[11px] mb-1">
          <Code className="w-3.5 h-3.5 text-cyber-accent" />
          <span>Total Threats</span>
        </div>
        <div className="text-lg font-bold font-mono text-white">
          {result.threats.length}
        </div>
      </div>

      <div className="glass-card p-2.5 rounded-lg border border-slate-800/80">
        <div className="flex items-center gap-1.5 text-slate-400 text-[11px] mb-1">
          <Sparkles className="w-3.5 h-3.5 text-emerald-400" />
          <span>Clean Ratio</span>
        </div>
        <div className="text-lg font-bold font-mono text-emerald-400">
          {result.cleanTextRatio}%
        </div>
      </div>
    </div>
  );
};
