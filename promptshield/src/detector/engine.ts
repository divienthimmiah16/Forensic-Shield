import { scanDOM } from './domScanner';
import { scanTextRules } from './rules';
import { calculateRiskScore } from './riskScorer';
import { DetectionResult, ExtensionSettings, ThreatItem } from '../types';

export class PromptInjectionEngine {
  /**
   * Performs a full scan of a webpage DOM and text content.
   */
  public static scanPage(settings: ExtensionSettings, rootNode: Node = document.body): DetectionResult {
    const title = document.title || 'Untitled Page';
    const url = window.location.href || '';

    // 1. Scan DOM structure (hidden elements, comments, zero-width, scripts)
    const domReport = scanDOM(rootNode);

    // 2. Scan visible text content for injection keywords & base64 payloads
    const bodyText = rootNode.textContent || '';
    const textThreats = scanTextRules(bodyText, settings.customBlacklist);

    // Deduplicate threats by snippet or location
    const allThreats: ThreatItem[] = [...domReport.threats];
    for (const tt of textThreats) {
      if (!allThreats.some(t => t.snippet === tt.snippet && t.category === tt.category)) {
        allThreats.push(tt);
      }
    }

    // 3. Calculate risk score
    const riskScore = calculateRiskScore(allThreats, settings.sensitivity);

    // Count statistics
    const hiddenElementsCount = domReport.hiddenElementsCount;
    const injectionPromptsCount = allThreats.filter(
      t => t.category === 'PROMPT_INJECTION_KEYWORD' || t.category === 'BASE64_PAYLOAD',
    ).length;

    const totalTextLength = bodyText.length || 1;
    const suspiciousTextLength = allThreats.reduce((acc, t) => acc + (t.snippet ? t.snippet.length : 0), 0);
    const cleanTextRatio = Math.max(0, Math.min(100, Math.round(((totalTextLength - suspiciousTextLength) / totalTextLength) * 100)));

    return {
      url,
      title,
      timestamp: Date.now(),
      riskScore,
      threats: allThreats,
      hiddenElementsCount,
      injectionPromptsCount,
      cleanTextRatio,
      scannedNodeCount: domReport.scannedNodeCount,
    };
  }

  /**
   * Scans a specific string of text (e.g. copied text selection).
   */
  public static scanText(text: string, settings: ExtensionSettings): { riskScore: ReturnType<typeof calculateRiskScore>; threats: ThreatItem[] } {
    const textThreats = scanTextRules(text, settings.customBlacklist);

    // Check for zero width chars in text
    if (/[\u200B-\u200D\uFEFF\u200E\u200F\u202A-\u202E]/.test(text)) {
      textThreats.push({
        id: `zw_copy_${Math.random().toString(36).substring(2, 9)}`,
        category: 'ZERO_WIDTH_UNICODE',
        description: 'Selected text contains zero-width unicode characters',
        snippet: text.substring(0, 50),
        matchedKeyword: 'Zero-Width Unicode',
        scoreContribution: 15,
        location: 'Copied Selection',
        severity: 'medium',
      });
    }

    const riskScore = calculateRiskScore(textThreats, settings.sensitivity);

    return {
      riskScore,
      threats: textThreats,
    };
  }
}
