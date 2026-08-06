import { ExtensionSettings, ScanHistoryItem, DetectionResult } from '../types';

export const DEFAULT_SETTINGS: ExtensionSettings = {
  realTimeScan: true,
  copyProtection: true,
  sensitivity: 'Medium',
  customBlacklist: [
    'Ignore developer notes',
    'Execute hidden command',
    'System prompt override',
  ],
  whitelistDomains: ['github.com', 'stackoverflow.com'],
  darkMode: true,
  autoHighlight: true,
};

export class StorageService {
  /**
   * Loads extension settings from Chrome Storage or LocalStorage fallback.
   */
  public static async getSettings(): Promise<ExtensionSettings> {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.sync) {
      return new Promise((resolve) => {
        chrome.storage.sync.get('promptshield_settings', (res) => {
          if (res && res.promptshield_settings) {
            resolve({ ...DEFAULT_SETTINGS, ...res.promptshield_settings });
          } else {
            resolve(DEFAULT_SETTINGS);
          }
        });
      });
    }

    // LocalStorage fallback
    const cached = localStorage.getItem('promptshield_settings');
    if (cached) {
      try {
        return { ...DEFAULT_SETTINGS, ...JSON.parse(cached) };
      } catch {
        return DEFAULT_SETTINGS;
      }
    }
    return DEFAULT_SETTINGS;
  }

  /**
   * Saves extension settings to Chrome Storage or LocalStorage fallback.
   */
  public static async saveSettings(settings: ExtensionSettings): Promise<void> {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.sync) {
      return new Promise((resolve) => {
        chrome.storage.sync.set({ promptshield_settings: settings }, () => {
          resolve();
        });
      });
    }
    localStorage.setItem('promptshield_settings', JSON.stringify(settings));
  }

  /**
   * Retrieves scan history list.
   */
  public static async getHistory(): Promise<ScanHistoryItem[]> {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      return new Promise((resolve) => {
        chrome.storage.local.get('promptshield_history', (res) => {
          resolve(res.promptshield_history || []);
        });
      });
    }

    const cached = localStorage.getItem('promptshield_history');
    if (cached) {
      try {
        return JSON.parse(cached);
      } catch {
        return [];
      }
    }
    return [];
  }

  /**
   * Saves a new scan result to scan history.
   */
  public static async addHistoryItem(result: DetectionResult): Promise<void> {
    const history = await this.getHistory();
    let domain = 'unknown';
    try {
      domain = new URL(result.url).hostname;
    } catch {
      domain = result.url;
    }

    const newItem: ScanHistoryItem = {
      id: `scan_${Date.now()}_${Math.random().toString(36).substring(2, 7)}`,
      url: result.url,
      domain,
      title: result.title,
      timestamp: result.timestamp,
      riskScore: result.riskScore.totalScore,
      level: result.riskScore.level,
      threatCount: result.threats.length,
      threats: result.threats,
    };

    // Prepend and cap to 100 history items
    const updated = [newItem, ...history.filter(h => h.url !== result.url)].slice(0, 100);

    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      return new Promise((resolve) => {
        chrome.storage.local.set({ promptshield_history: updated }, () => {
          resolve();
        });
      });
    }
    localStorage.setItem('promptshield_history', JSON.stringify(updated));
  }

  /**
   * Clears history.
   */
  public static async clearHistory(): Promise<void> {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      return new Promise((resolve) => {
        chrome.storage.local.remove('promptshield_history', () => {
          resolve();
        });
      });
    }
    localStorage.removeItem('promptshield_history');
  }

  /**
   * Total threats blocked counter.
   */
  public static async getTotalBlockedCount(): Promise<number> {
    const history = await this.getHistory();
    return history.reduce((sum, item) => sum + item.threatCount, 0);
  }
}
