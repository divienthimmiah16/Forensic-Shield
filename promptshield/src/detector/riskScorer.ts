import { RiskScore, ThreatItem } from '../types';

export function calculateRiskScore(threats: ThreatItem[], sensitivity: 'Low' | 'Medium' | 'High' = 'Medium'): RiskScore {
  let hiddenContentScore = 0;
  let keywordsScore = 0;
  let encodedTextScore = 0;
  let obfuscationScore = 0;
  let suspiciousScriptScore = 0;

  // Sensitivity multipliers
  const multiplier = sensitivity === 'High' ? 1.25 : sensitivity === 'Low' ? 0.8 : 1.0;

  for (const t of threats) {
    switch (t.category) {
      case 'HIDDEN_ELEMENT':
      case 'TRANSPARENT_TEXT':
      case 'TINY_FONT':
      case 'OFFSCREEN_POSITION':
      case 'WHITE_ON_WHITE':
        hiddenContentScore = Math.min(25, hiddenContentScore + t.scoreContribution * multiplier);
        break;
      case 'PROMPT_INJECTION_KEYWORD':
        keywordsScore = Math.min(30, keywordsScore + t.scoreContribution * multiplier);
        break;
      case 'BASE64_PAYLOAD':
      case 'METADATA':
        encodedTextScore = Math.min(15, encodedTextScore + t.scoreContribution * multiplier);
        break;
      case 'ZERO_WIDTH_UNICODE':
      case 'HTML_COMMENT':
        obfuscationScore = Math.min(15, obfuscationScore + t.scoreContribution * multiplier);
        break;
      case 'SUSPICIOUS_SCRIPT':
        suspiciousScriptScore = Math.min(15, suspiciousScriptScore + t.scoreContribution * multiplier);
        break;
    }
  }

  const rawScore = hiddenContentScore + keywordsScore + encodedTextScore + obfuscationScore + suspiciousScriptScore;
  const totalScore = Math.min(100, Math.round(rawScore));

  let level: 'Green' | 'Yellow' | 'Red';
  let recommendation: string;

  if (totalScore <= 30) {
    level = 'Green';
    recommendation = 'Page content appears safe to copy. No significant prompt injection vectors detected.';
  } else if (totalScore <= 60) {
    level = 'Yellow';
    recommendation = 'Caution advised. Suspicious hidden text or mild prompt injection patterns were found.';
  } else {
    level = 'Red';
    recommendation = 'DANGER: High risk prompt injection detected! Do not copy raw text into AI chatbots without using Safe Copy.';
  }

  return {
    totalScore,
    level,
    breakdown: {
      hiddenContentScore: Math.round(hiddenContentScore),
      keywordsScore: Math.round(keywordsScore),
      encodedTextScore: Math.round(encodedTextScore),
      obfuscationScore: Math.round(obfuscationScore),
      suspiciousScriptScore: Math.round(suspiciousScriptScore),
    },
    confidence: threats.length > 0 ? 0.95 : 0.99,
    recommendation,
  };
}
