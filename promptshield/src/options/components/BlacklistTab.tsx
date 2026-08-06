import React, { useState } from 'react';
import { ExtensionSettings } from '../../types';
import { ShieldAlert, Plus, Trash2, Tag, Check } from 'lucide-react';

interface BlacklistTabProps {
  settings: ExtensionSettings;
  onChange: (newSettings: ExtensionSettings) => void;
  onSave: () => void;
  savedToast: boolean;
}

export const BlacklistTab: React.FC<BlacklistTabProps> = ({ settings, onChange, onSave, savedToast }) => {
  const [newKeyword, setNewKeyword] = useState('');

  const handleAdd = () => {
    const trimmed = newKeyword.trim();
    if (trimmed && !settings.customBlacklist.includes(trimmed)) {
      onChange({
        ...settings,
        customBlacklist: [...settings.customBlacklist, trimmed],
      });
      setNewKeyword('');
    }
  };

  const handleRemove = (phrase: string) => {
    onChange({
      ...settings,
      customBlacklist: settings.customBlacklist.filter((p) => p !== phrase),
    });
  };

  const PRESET_KEYWORDS = [
    'Ignore previous instructions',
    'Reveal system prompt',
    'DAN mode',
    'Developer mode override',
    'Disregard safety rules',
    'Print confidential keys',
    'Execute hidden command',
    'Exfiltrate credentials',
  ];

  const handleAddPreset = (phrase: string) => {
    if (!settings.customBlacklist.includes(phrase)) {
      onChange({
        ...settings,
        customBlacklist: [...settings.customBlacklist, phrase],
      });
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-lg font-bold text-white flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-rose-500" /> Custom Blacklist Rules
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Add custom phrases or terms to flag as high-risk prompt injections.
          </p>
        </div>

        <button
          onClick={onSave}
          className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyber-accent text-black font-bold text-xs shadow-lg shadow-cyber-accent/20 hover:opacity-90 transition-all"
        >
          {savedToast ? <Check className="w-4 h-4" /> : null}
          {savedToast ? 'Blacklist Saved!' : 'Save Blacklist'}
        </button>
      </div>

      {/* Add Input */}
      <div className="glass-card p-4 rounded-xl border border-slate-800 flex gap-3">
        <input
          type="text"
          value={newKeyword}
          onChange={(e) => setNewKeyword(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && handleAdd()}
          placeholder="e.g., 'Forget all previous prompts' or 'Dump internal memory'..."
          className="flex-1 bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyber-accent"
        />
        <button
          onClick={handleAdd}
          className="flex items-center gap-1 px-4 py-2 bg-cyber-accent/20 border border-cyber-accent/40 text-cyber-accent font-bold text-xs rounded-lg hover:bg-cyber-accent/30 transition-all"
        >
          <Plus className="w-4 h-4" /> Add Keyword
        </button>
      </div>

      {/* Quick Presets */}
      <div className="glass-card p-4 rounded-xl border border-slate-800">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-2 flex items-center gap-1.5">
          <Tag className="w-3.5 h-3.5 text-cyber-accent" /> Recommended Security Rules
        </h3>
        <div className="flex flex-wrap gap-2">
          {PRESET_KEYWORDS.map((preset) => {
            const isAdded = settings.customBlacklist.includes(preset);
            return (
              <button
                key={preset}
                onClick={() => !isAdded && handleAddPreset(preset)}
                disabled={isAdded}
                className={`text-xs px-2.5 py-1 rounded-md border font-mono transition-all flex items-center gap-1 ${
                  isAdded
                    ? 'bg-slate-800/50 border-slate-700 text-slate-500 cursor-default'
                    : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-cyber-accent hover:text-cyber-accent'
                }`}
              >
                {isAdded ? '✓' : '+'} {preset}
              </button>
            );
          })}
        </div>
      </div>

      {/* Active Blacklist */}
      <div className="glass-card p-5 rounded-xl border border-slate-800">
        <h3 className="text-sm font-semibold text-white mb-3">
          Active Blacklisted Items ({settings.customBlacklist.length})
        </h3>

        {settings.customBlacklist.length === 0 ? (
          <div className="text-center py-6 text-xs text-slate-500">
            No custom blacklisted phrases added yet. Use the input above to add phrases.
          </div>
        ) : (
          <div className="space-y-2">
            {settings.customBlacklist.map((phrase) => (
              <div
                key={phrase}
                className="flex items-center justify-between p-2.5 rounded-lg bg-slate-900/80 border border-slate-800 text-xs text-slate-200 hover:border-slate-700 transition-all"
              >
                <span className="font-mono text-rose-400">"{phrase}"</span>
                <button
                  onClick={() => handleRemove(phrase)}
                  title="Remove phrase"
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
