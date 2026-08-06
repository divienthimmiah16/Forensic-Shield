import { ExtensionSettings, DetectionResult } from '../types';
import { PromptInjectionEngine } from '../detector/engine';
import { ThreatHighlighter } from './threatHighlighter';
import { MessagingService } from '../services/messagingService';

export class ContentScanner {
  private settings: ExtensionSettings;
  private observer: MutationObserver | null = null;
  private debounceTimer: number | null = null;
  private lastResult: DetectionResult | null = null;

  constructor(settings: ExtensionSettings) {
    this.settings = settings;
  }

  /**
   * Starts webpage scanner and mutation observer.
   */
  public start(): void {
    // Check if domain is whitelisted
    const currentDomain = window.location.hostname;
    if (this.settings.whitelistDomains.some(domain => currentDomain.includes(domain))) {
      console.log(`[PromptShield] Domain "${currentDomain}" is whitelisted. Skipping scan.`);
      return;
    }

    // Initial page scan
    this.runScan();

    // Start MutationObserver for real-time DOM monitoring
    if (this.settings.realTimeScan) {
      this.initMutationObserver();
    }
  }

  public runScan(): DetectionResult {
    const result = PromptInjectionEngine.scanPage(this.settings);
    this.lastResult = result;

    // Send scan result to background worker
    MessagingService.sendToBackground({
      type: 'PAGE_SCAN_COMPLETE',
      payload: result,
    });

    // Auto highlight if enabled
    if (this.settings.autoHighlight) {
      ThreatHighlighter.highlightThreats(result.threats);
    }

    return result;
  }

  public getLastResult(): DetectionResult | null {
    return this.lastResult;
  }

  private initMutationObserver(): void {
    if (this.observer) this.observer.disconnect();

    this.observer = new MutationObserver((mutations) => {
      // Filter out PromptShield's own UI mutations
      const isInternalMutation = mutations.every(m => {
        const target = m.target as HTMLElement;
        return target.closest && target.closest('[data-promptshield]');
      });

      if (isInternalMutation) return;

      // Debounce scan calls to every 1.5s to minimize CPU impact
      if (this.debounceTimer) window.clearTimeout(this.debounceTimer);

      this.debounceTimer = window.setTimeout(() => {
        this.runScan();
      }, 1500);
    });

    this.observer.observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true,
    });
  }

  public stop(): void {
    if (this.observer) {
      this.observer.disconnect();
      this.observer = null;
    }
    ThreatHighlighter.clearHighlights();
  }
}
