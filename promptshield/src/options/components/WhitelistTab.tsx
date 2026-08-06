import React, { useState } from 'react';
import { ExtensionSettings } from '../../types';
import { ShieldCheck, Plus, Trash2, Globe, Check } from 'lucide-react';

interface WhitelistTabProps {
  settings: ExtensionSettings;
  onChange: (newSettings: ExtensionSettings) => void;
  onSave: () => void;
  savedToast: boolean;
}

export const WhitelistTab: React.FC<WhitelistTabProps> = ({ settings, onChange, onSave, savedToast }) => {
  const [newDomain, setNewDomain] = useState('');

  const handleAdd = () => {
    let trimmed = newDomain.trim().toLowerCase();
    if (!trimmed) return;

    try {
      if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
        trimmed = new URL(trimmed).hostname;
      }
    } catch {
      // Raw string
    }

    if (trimmed && !settings.whitelistDomains.includes(trimmed)) {
      onChange({
        ...settings,
        whitelistDomains: [...settings.whitelistDomains, trimmed],
      });
      setNewDomain('');
    }
  };

  const handleRemove = (domain: string) => {
    onChange({
      ...settings,
      whitelistDomains: settings.whitelistDomains.filter((d) => d !== domain),
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-lg font-bold text-white flex items-center gap-2">
            <Globe className="w-5 h-5 text-cyber-accent" /> Trusted Website Whitelist
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Add trusted web domains to bypass DOM scanning and copy interception.
          </p>
        </div>

        <button
          onClick={onSave}
          className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyber-accent text-black font-bold text-xs shadow-lg shadow-cyber-accent/20 hover:opacity-90 transition-all"
        >
          {savedToast ? <Check className="w-4 h-4" /> : null}
          {savedToast ? 'Whitelist Saved!' : 'Save Whitelist'}
        </button>
      </div>

      {/* Add Input */}
      <div className="glass-card p-4 rounded-xl border border-slate-800 flex gap-3">
        <input
          type="text"
          value={newDomain}
          onChange={(e) => setNewDomain(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && handleAdd()}
          placeholder="e.g., 'internal-portal.company.com' or 'docs.python.org'..."
          className="flex-1 bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyber-accent"
        />
        <button
          onClick={handleAdd}
          className="flex items-center gap-1 px-4 py-2 bg-cyber-accent/20 border border-cyber-accent/40 text-cyber-accent font-bold text-xs rounded-lg hover:bg-cyber-accent/30 transition-all"
        >
          <Plus className="w-4 h-4" /> Whitelist Domain
        </button>
      </div>

      {/* Active Whitelist */}
      <div className="glass-card p-5 rounded-xl border border-slate-800">
        <h3 className="text-sm font-semibold text-white mb-3">
          Whitelisted Domains ({settings.whitelistDomains.length})
        </h3>

        {settings.whitelistDomains.length === 0 ? (
          <div className="text-center py-6 text-xs text-slate-500">
            No domains whitelisted. PromptShield will scan all loaded webpages.
          </div>
        ) : (
          <div className="space-y-2">
            {settings.whitelistDomains.map((domain) => (
              <div
                key={domain}
                className="flex items-center justify-between p-2.5 rounded-lg bg-slate-900/80 border border-slate-800 text-xs text-slate-200 hover:border-slate-700 transition-all"
              >
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  <span className="font-mono text-emerald-300">{domain}</span>
                </div>
                <button
                  onClick={() => handleRemove(domain)}
                  title="Remove domain"
                  className="p-1 rounded text-slate-500 hover:text-rose-400 hover:bg-slate-800 transition-all"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
