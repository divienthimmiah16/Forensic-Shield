import React from 'react';
import { RiskScore } from '../../types';
import { ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react';

interface RiskGaugeProps {
  riskScore: RiskScore;
}

export const RiskGauge: React.FC<RiskGaugeProps> = ({ riskScore }) => {
  const score = Math.max(0, Math.min(100, riskScore.totalScore));
  const level = riskScore.level;

  let colorClass = 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10';
  let strokeColor = '#00e676';
  let Icon = ShieldCheck;

  if (level === 'Yellow') {
    colorClass = 'text-amber-400 border-amber-500/30 bg-amber-500/10';
    strokeColor = '#ffb300';
    Icon = AlertTriangle;
  } else if (level === 'Red') {
    colorClass = 'text-rose-500 border-rose-500/40 bg-rose-500/10';
    strokeColor = '#ff1744';
    Icon = ShieldAlert;
  }

  // SVG Gauge metrics
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  return (
    <div className="flex flex-col items-center justify-center py-4 px-4 glass-card rounded-xl border border-slate-800/80">
      <div className="relative w-28 h-28 flex items-center justify-center">
        {/* SVG Radial Progress */}
        <svg className="w-full h-full transform -rotate-90">
          <circle
            cx="56"
            cy="56"
            r={radius}
            className="stroke-slate-800"
            strokeWidth="8"
            fill="transparent"
          />
          <circle
            cx="56"
            cy="56"
            r={radius}
            stroke={strokeColor}
            strokeWidth="8"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            fill="transparent"
            className="transition-all duration-700 ease-out"
          />
        </svg>

        {/* Center score & icon */}
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <Icon className="w-5 h-5 mb-0.5" style={{ color: strokeColor }} />
          <span className="text-2xl font-extrabold font-mono text-white leading-none">
            {score}
          </span>
          <span className="text-[10px] text-slate-400 font-mono mt-0.5">/ 100</span>
        </div>
      </div>

      <div className={`mt-3 px-3 py-1 rounded-full text-xs font-bold uppercase tracking-wider border flex items-center gap-1.5 ${colorClass}`}>
        <span>{level} Risk Level</span>
      </div>

      <p className="text-[11px] text-slate-300 text-center mt-2 px-2 line-clamp-2 leading-relaxed">
        {riskScore.recommendation}
      </p>
    </div>
  );
};
