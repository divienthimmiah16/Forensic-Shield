export type ThreatCategory =
  | 'HIDDEN_ELEMENT'
  | 'TRANSPARENT_TEXT'
  | 'TINY_FONT'
  | 'OFFSCREEN_POSITION'
  | 'WHITE_ON_WHITE'
  | 'HTML_COMMENT'
  | 'METADATA'
  | 'ZERO_WIDTH_UNICODE'
  | 'BASE64_PAYLOAD'
  | 'PROMPT_INJECTION_KEYWORD'
  | 'SUSPICIOUS_SCRIPT';

export type ThreatSeverity = 'low' | 'medium' | 'high';

export interface ThreatItem {
  id: string;
  category: ThreatCategory;
  description: string;
  snippet: string;
  matchedKeyword?: string;
  scoreContribution: number;
  location: string;
  nodeSelector?: string;
  severity: ThreatSeverity;
}

export interface RiskScore {
  totalScore: number; // 0 to 100
  level: 'Green' | 'Yellow' | 'Red';
  breakdown: {
    hiddenContentScore: number;
    keywordsScore: number;
    encodedTextScore: number;
    obfuscationScore: number;
    suspiciousScriptScore: number;
  };
  confidence: number;
  recommendation: string;
}

export interface DetectionResult {
  url: string;
  title: string;
  timestamp: number;
  riskScore: RiskScore;
  threats: ThreatItem[];
  hiddenElementsCount: number;
  injectionPromptsCount: number;
  cleanTextRatio: number;
  scannedNodeCount: number;
}

export interface ExtensionSettings {
  realTimeScan: boolean;
  copyProtection: boolean;
  sensitivity: 'Low' | 'Medium' | 'High';
  customBlacklist: string[];
  whitelistDomains: string[];
  darkMode: boolean;
  autoHighlight: boolean;
}

export interface ScanHistoryItem {
  id: string;
  url: string;
  domain: string;
  title: string;
  timestamp: number;
  riskScore: number;
  level: 'Green' | 'Yellow' | 'Red';
  threatCount: number;
  threats: ThreatItem[];
}

export interface CopyInterceptMessage {
  type: 'COPY_INTERCEPT_REQUEST';
  payload: {
    copiedText: string;
    riskScore: RiskScore;
    threats: ThreatItem[];
  };
}

export interface SafeCopyResult {
  originalText: string;
  sanitizedText: string;
  removedItemsCount: number;
  removedKeywords: string[];
}
