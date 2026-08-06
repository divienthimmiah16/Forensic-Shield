import React from 'react';
import { ShieldCheck, Settings, ExternalLink } from 'lucide-react';

interface HeaderProps {
  onOpenOptions: () => void;
}

export const Header: React.FC<HeaderProps> = ({ onOpenOptions }) => {
  return (
    <header className="flex items-center justify-between px-4 py-3 border-b border-slate-800 bg-cyber-card/80 backdrop-blur-md">
      <div className="flex items-center gap-2.5">
        <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyber-accent to-cyber-darkBlue flex items-center justify-center shadow-lg shadow-cyber-accent/20">
          <ShieldCheck className="w-5 h-5 text-black stroke-[2.5]" />
        </div>
        <div>
          <h1 className="text-sm font-bold tracking-tight text-white flex items-center gap-1.5">
            PromptShield
            <span className="text-[10px] font-mono font-medium px-1.5 py-0.5 rounded bg-cyber-accent/10 text-cyber-accent border border-cyber-accent/30">
              MV3
            </span>
          </h1>
          <p className="text-[11px] text-slate-400 font-mono">Injection Detector</p>
        </div>
      </div>

      <button
        onClick={onOpenOptions}
        title="Open Security Center Settings"
        className="p-2 rounded-lg bg-slate-800/60 hover:bg-slate-700/80 text-slate-300 hover:text-cyber-accent transition-all border border-slate-700/50"
      >
        <Settings className="w-4 h-4" />
      </button>
    </header>
  );
};
