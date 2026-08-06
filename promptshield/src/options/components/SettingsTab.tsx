import React from 'react';
import { ExtensionSettings } from '../../types';
import { Shield, Eye, Copy, Sliders, Moon, Download, Upload, Check } from 'lucide-react';

interface SettingsTabProps {
  settings: ExtensionSettings;
  onChange: (newSettings: ExtensionSettings) => void;
  onSave: () => void;
  savedToast: boolean;
}

export const SettingsTab: React.FC<SettingsTabProps> = ({ settings, onChange, onSave, savedToast }) => {
  const toggleSetting = (key: keyof ExtensionSettings) => {
    onChange({ ...settings, [key]: !settings[key] });
  };

  const handleSensitivityChange = (val: 'Low' | 'Medium' | 'High') => {
    onChange({ ...settings, sensitivity: val });
  };

  const handleExportConfig = () => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(settings, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `promptshield_config_${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const handleImportConfig = (e: React.ChangeEvent<HTMLInputElement>) => {
    const fileReader = new FileReader();
    if (e.target.files && e.target.files[0]) {
      fileReader.readAsText(e.target.files[0], 'UTF-8');
      fileReader.onload = (event) => {
        try {
          const parsed = JSON.parse(event.target?.result as string);
          onChange({ ...settings, ...parsed });
        } catch {
          alert('Invalid JSON configuration file.');
        }
      };
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-lg font-bold text-white flex items-center gap-2">
            <Sliders className="w-5 h-5 text-cyber-accent" /> Security & Scanning Configuration
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">Customize real-time scanning behavior, copy protection, and sensitivity thresholds.</p>
        </div>

        <button
          onClick={onSave}
          className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyber-accent text-black font-bold text-xs shadow-lg shadow-cyber-accent/20 hover:opacity-90 transition-all"
        >
          {savedToast ? <Check className="w-4 h-4" /> : null}
          {savedToast ? 'Settings Saved!' : 'Save Changes'}
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Real-time Scanning */}
        <div className="glass-card p-4 rounded-xl border border-slate-800 flex items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-lg bg-cyber-accent/10 border border-cyber-accent/30 text-cyber-accent mt-0.5">
              <Eye className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">Real-Time Webpage Scanner</h3>
              <p className="text-xs text-slate-400 mt-1">
                Continuously monitor DOM changes via MutationObserver to detect hidden text & prompt injections.
              </p>
            </div>
          </div>
          <button
            onClick={() => toggleSetting('realTimeScan')}
            className={`w-11 h-6 rounded-full transition-colors relative p-0.5 ${settings.realTimeScan ? 'bg-cyber-accent' : 'bg-slate-800'}`}
          >
            <div className={`w-5 h-5 rounded-full bg-slate-900 shadow-md transform transition-transform ${settings.realTimeScan ? 'translate-x-5' : 'translate-x-0'}`} />
          </button>
        </div>

        {/* Copy Protection */}
        <div className="glass-card p-4 rounded-xl border border-slate-800 flex items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-400 mt-0.5">
              <Copy className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">Copy Protection Interceptor</h3>
              <p className="text-xs text-slate-400 mt-1">
                Intercept copy events to scan selected text and trigger warning popups on dangerous injections.
              </p>
            </div>
          </div>
          <button
            onClick={() => toggleSetting('copyProtection')}
            className={`w-11 h-6 rounded-full transition-colors relative p-0.5 ${settings.copyProtection ? 'bg-cyber-accent' : 'bg-slate-800'}`}
          >
            <div className={`w-5 h-5 rounded-full bg-slate-900 shadow-md transform transition-transform ${settings.copyProtection ? 'translate-x-5' : 'translate-x-0'}`} />
          </button>
        </div>

        {/* Auto Highlight */}
        <div className="glass-card p-4 rounded-xl border border-slate-800 flex items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-400 mt-0.5">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">Auto Highlight Threats</h3>
              <p className="text-xs text-slate-400 mt-1">
                Automatically render colored outlines (Yellow/Red) over suspicious text nodes directly on webpages.
              </p>
            </div>
          </div>
          <button
            onClick={() => toggleSetting('autoHighlight')}
            className={`w-11 h-6 rounded-full transition-colors relative p-0.5 ${settings.autoHighlight ? 'bg-cyber-accent' : 'bg-slate-800'}`}
          >
            <div className={`w-5 h-5 rounded-full bg-slate-900 shadow-md transform transition-transform ${settings.autoHighlight ? 'translate-x-5' : 'translate-x-0'}`} />
          </button>
        </div>

        {/* Dark Mode */}
        <div className="glass-card p-4 rounded-xl border border-slate-800 flex items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-lg bg-purple-500/10 border border-purple-500/30 text-purple-400 mt-0.5">
              <Moon className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">Dark Cybersecurity Theme</h3>
              <p className="text-xs text-slate-400 mt-1">
                Enforce dark mode UI aesthetic with glassmorphism cards and neon accents across extension dashboards.
              </p>
            </div>
          </div>
          <button
            onClick={() => toggleSetting('darkMode')}
            className={`w-11 h-6 rounded-full transition-colors relative p-0.5 ${settings.darkMode ? 'bg-cyber-accent' : 'bg-slate-800'}`}
          >
            <div className={`w-5 h-5 rounded-full bg-slate-900 shadow-md transform transition-transform ${settings.darkMode ? 'translate-x-5' : 'translate-x-0'}`} />
          </button>
        </div>
      </div>

      {/* Detection Sensitivity */}
      <div className="glass-card p-5 rounded-xl border border-slate-800">
        <h3 className="text-sm font-semibold text-white mb-2">Detection Sensitivity Level</h3>
        <p className="text-xs text-slate-400 mb-4">Adjust risk score scoring weights and keyword matching strictness.</p>

        <div className="grid grid-cols-3 gap-3">
          {(['Low', 'Medium', 'High'] as const).map((lvl) => {
            const isSelected = settings.sensitivity === lvl;
            return (
              <button
                key={lvl}
                onClick={() => handleSensitivityChange(lvl)}
                className={`p-3 rounded-lg border text-xs font-bold transition-all text-center ${
                  isSelected
                    ? 'bg-cyber-accent/20 border-cyber-accent text-cyber-accent shadow-lg shadow-cyber-accent/10'
                    : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:border-slate-700'
                }`}
              >
                <div>{lvl} Sensitivity</div>
                <div className="text-[10px] font-normal text-slate-400 mt-1">
                  {lvl === 'Low' && 'Strict matching (fewer alerts)'}
                  {lvl === 'Medium' && 'Balanced detection (recommended)'}
                  {lvl === 'High' && 'Aggressive rules & warnings'}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Configuration Export / Import */}
      <div className="glass-card p-5 rounded-xl border border-slate-800 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-white">Import / Export Configuration</h3>
          <p className="text-xs text-slate-400 mt-0.5">Backup settings, custom blacklists, and trusted whitelist domains.</p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={handleExportConfig}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 transition-all"
          >
            <Download className="w-3.5 h-3.5" /> Export JSON
          </button>

          <label className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 cursor-pointer transition-all">
            <Upload className="w-3.5 h-3.5" /> Import JSON
            <input type="file" accept=".json" onChange={handleImportConfig} className="hidden" />
          </label>
        </div>
      </div>
    </div>
  );
};
