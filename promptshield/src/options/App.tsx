import React, { useEffect, useState } from 'react';
import { ExtensionSettings, ScanHistoryItem } from '../types';
import { StorageService, DEFAULT_SETTINGS } from '../services/storageService';
import { SettingsTab } from './components/SettingsTab';
import { BlacklistTab } from './components/BlacklistTab';
import { WhitelistTab } from './components/WhitelistTab';
import { HistoryTab } from './components/HistoryTab';
import { ShieldCheck, Sliders, ShieldAlert, Globe, History, CheckCircle2 } from 'lucide-react';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'settings' | 'blacklist' | 'whitelist' | 'history'>('settings');
  const [settings, setSettings] = useState<ExtensionSettings>(DEFAULT_SETTINGS);
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [savedToast, setSavedToast] = useState<boolean>(false);

  const loadAll = async () => {
    const loadedSettings = await StorageService.getSettings();
    setSettings(loadedSettings);
    const loadedHistory = await StorageService.getHistory();
    setHistory(loadedHistory);
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleSaveSettings = async () => {
    await StorageService.saveSettings(settings);
    setSavedToast(true);
    setTimeout(() => setSavedToast(false), 2500);
  };

  return (
    <div className="min-h-screen bg-cyber-bg text-slate-100 flex flex-col font-sans selection:bg-cyber-accent selection:text-black">
      {/* Top Header */}
      <header className="border-b border-slate-800 bg-cyber-card/80 backdrop-blur-md px-6 py-4 sticky top-0 z-40">
        <div className="max-w-6xl mx-auto flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyber-accent to-cyber-darkBlue flex items-center justify-center shadow-lg shadow-cyber-accent/20">
              <ShieldCheck className="w-6 h-6 text-black stroke-[2.5]" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
                PromptShield Security Center
                <span className="text-xs font-mono font-medium px-2 py-0.5 rounded bg-cyber-accent/10 text-cyber-accent border border-cyber-accent/30">
                  v1.0.0
                </span>
              </h1>
              <p className="text-xs text-slate-400">Malicious Prompt Injection & Hidden Text Defense System</p>
            </div>
          </div>

          {savedToast && (
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-cyber-accent/20 border border-cyber-accent/50 text-cyber-accent text-xs font-semibold animate-fade-in">
              <CheckCircle2 className="w-4 h-4" /> Changes Saved Successfully
            </div>
          )}
        </div>
      </header>

      {/* Main Content Area */}
      <div className="max-w-6xl mx-auto w-full flex-1 px-6 py-8 flex gap-8">
        {/* Navigation Sidebar */}
        <aside className="w-64 shrink-0 space-y-1">
          <button
            onClick={() => setActiveTab('settings')}
            className={`w-full flex items-center gap-3 px-4 py-3 rounded-xl text-xs font-semibold transition-all ${
              activeTab === 'settings'
                ? 'bg-cyber-accent/15 text-cyber-accent border border-cyber-accent/30 shadow-lg shadow-cyber-accent/10'
                : 'text-slate-400 hover:text-white hover:bg-slate-900/60'
            }`}
          >
            <Sliders className="w-4 h-4" /> General Settings
          </button>

          <button
            onClick={() => setActiveTab('blacklist')}
            className={`w-full flex items-center gap-3 px-4 py-3 rounded-xl text-xs font-semibold transition-all ${
              activeTab === 'blacklist'
                ? 'bg-rose-500/15 text-rose-400 border border-rose-500/30 shadow-lg shadow-rose-500/10'
                : 'text-slate-400 hover:text-white hover:bg-slate-900/60'
            }`}
          >
            <ShieldAlert className="w-4 h-4" /> Custom Blacklist
          </button>

          <button
            onClick={() => setActiveTab('whitelist')}
            className={`w-full flex items-center gap-3 px-4 py-3 rounded-xl text-xs font-semibold transition-all ${
              activeTab === 'whitelist'
                ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 shadow-lg shadow-emerald-500/10'
                : 'text-slate-400 hover:text-white hover:bg-slate-900/60'
            }`}
          >
            <Globe className="w-4 h-4" /> Whitelisted Sites
          </button>

          <button
            onClick={() => setActiveTab('history')}
            className={`w-full flex items-center gap-3 px-4 py-3 rounded-xl text-xs font-semibold transition-all ${
              activeTab === 'history'
                ? 'bg-cyber-accent/15 text-cyber-accent border border-cyber-accent/30 shadow-lg shadow-cyber-accent/10'
                : 'text-slate-400 hover:text-white hover:bg-slate-900/60'
            }`}
          >
            <History className="w-4 h-4" /> Audit Logs & History
          </button>
        </aside>

        {/* Tab Views */}
        <main className="flex-1 min-w-0">
          {activeTab === 'settings' && (
            <SettingsTab
              settings={settings}
              onChange={setSettings}
              onSave={handleSaveSettings}
              savedToast={savedToast}
            />
          )}

          {activeTab === 'blacklist' && (
            <BlacklistTab
              settings={settings}
              onChange={setSettings}
              onSave={handleSaveSettings}
              savedToast={savedToast}
            />
          )}

          {activeTab === 'whitelist' && (
            <WhitelistTab
              settings={settings}
              onChange={setSettings}
              onSave={handleSaveSettings}
              savedToast={savedToast}
            />
          )}

          {activeTab === 'history' && (
            <HistoryTab history={history} onRefresh={loadAll} />
          )}
        </main>
      </div>
    </div>
  );
};
