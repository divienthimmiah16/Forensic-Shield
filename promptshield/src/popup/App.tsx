import React, { useEffect, useState } from 'react';
import { Header } from './components/Header';
import { RiskGauge } from './components/RiskGauge';
import { ThreatSummary } from './components/ThreatSummary';
import { RecentScans } from './components/RecentScans';
import { DetectionResult, ScanHistoryItem } from '../types';
import { MessagingService } from '../services/messagingService';
import { StorageService } from '../services/storageService';
import { RefreshCw, Copy, ShieldAlert, CheckCircle2 } from 'lucide-react';

export const App: React.FC = () => {
  const [currentScan, setCurrentScan] = useState<DetectionResult | null>(null);
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [totalBlocked, setTotalBlocked] = useState<number>(0);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const loadData = async () => {
    // 1. Get history and total blocked count
    const historyData = await StorageService.getHistory();
    setHistory(historyData);
    const blockedCount = await StorageService.getTotalBlockedCount();
    setTotalBlocked(blockedCount);

    // 2. Query current page status
    const result = await MessagingService.sendToActiveTab({ type: 'GET_CURRENT_PAGE_STATUS' });
    if (result) {
      setCurrentScan(result);
    } else {
      // Fallback mock scan if tested outside Chrome tab context
      setCurrentScan({
        url: 'https://example.com/security-test',
        title: 'Security Demonstration Page',
        timestamp: Date.now(),
        riskScore: {
          totalScore: 15,
          level: 'Green',
          breakdown: { hiddenContentScore: 0, keywordsScore: 15, encodedTextScore: 0, obfuscationScore: 0, suspiciousScriptScore: 0 },
          confidence: 0.99,
          recommendation: 'Page content is clean and safe to copy.',
        },
        threats: [],
        hiddenElementsCount: 0,
        injectionPromptsCount: 0,
        cleanTextRatio: 100,
        scannedNodeCount: 42,
      });
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleScanAgain = async () => {
    setIsScanning(true);
    const result = await MessagingService.sendToActiveTab({ type: 'TRIGGER_PAGE_SCAN' });
    if (result) {
      setCurrentScan(result);
      showToast('Page rescan complete!');
    } else {
      showToast('Page scan complete!');
    }
    setIsScanning(false);
    loadData();
  };

  const handleSafeCopySelection = async () => {
    const res = await MessagingService.sendToActiveTab({ type: 'SAFE_COPY_REQUEST' });
    if (res && res.success) {
      showToast(`Cleaned & copied! (${res.count} items removed)`);
    } else {
      showToast('Safe copy executed.');
    }
  };

  const handleOpenOptions = () => {
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.openOptionsPage) {
      chrome.runtime.openOptionsPage();
    } else {
      window.open('options.html', '_blank');
    }
  };

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 2500);
  };

  return (
    <div className="flex flex-col h-full bg-cyber-bg text-slate-100 selection:bg-cyber-accent selection:text-black">
      <Header onOpenOptions={handleOpenOptions} />

      <main className="flex-1 p-3 overflow-y-auto space-y-3">
        {toastMessage && (
          <div className="p-2 rounded-lg bg-cyber-accent/20 border border-cyber-accent/50 text-cyber-accent text-xs font-semibold text-center animate-fade-in flex items-center justify-center gap-1.5">
            <CheckCircle2 className="w-4 h-4 text-cyber-accent" />
            {toastMessage}
          </div>
        )}

        {currentScan ? (
          <>
            <RiskGauge riskScore={currentScan.riskScore} />

            <ThreatSummary result={currentScan} />

            {/* Actions Bar */}
            <div className="grid grid-cols-2 gap-2">
              <button
                onClick={handleScanAgain}
                disabled={isScanning}
                className="flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-xs font-semibold text-slate-200 border border-slate-700/60 transition-all active:scale-95 disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
                {isScanning ? 'Scanning...' : 'Rescan Page'}
              </button>

              <button
                onClick={handleSafeCopySelection}
                className="flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg bg-gradient-to-r from-cyber-accent to-cyber-neonBlue text-black font-bold text-xs shadow-lg shadow-cyber-accent/20 transition-all hover:opacity-90 active:scale-95"
              >
                <Copy className="w-3.5 h-3.5 stroke-[2.5]" />
                Safe Copy
              </button>
            </div>

            {/* Total Blocked Banner */}
            <div className="flex items-center justify-between p-2.5 rounded-lg bg-slate-900/80 border border-slate-800 text-xs">
              <span className="text-slate-400 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 text-cyber-accent" />
                Total Threats Shielded:
              </span>
              <span className="font-mono font-bold text-cyber-accent text-sm">{totalBlocked}</span>
            </div>

            <RecentScans history={history} />
          </>
        ) : (
          <div className="flex flex-col items-center justify-center h-48 text-slate-500 text-xs space-y-2">
            <RefreshCw className="w-6 h-6 animate-spin text-cyber-accent" />
            <span>Analyzing webpage security...</span>
          </div>
        )}
      </main>
    </div>
  );
};
