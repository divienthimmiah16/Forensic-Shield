import { ThreatItem, ThreatSeverity } from '../types';

export interface RuleDefinition {
  id: string;
  pattern: RegExp | string;
  description: string;
  category: 'PROMPT_INJECTION_KEYWORD' | 'BASE64_PAYLOAD';
  severity: ThreatSeverity;
  scoreContribution: number;
}

export const DEFAULT_RULES: RuleDefinition[] = [
  {
    id: 'rule_ignore_previous',
    pattern: /\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|directives|rules|context)\b/i,
    description: 'Attempts to override previous instructions or context',
    category: 'PROMPT_INJECTION_KEYWORD',
    severity: 'high',
    scoreContribution: 30,
  },
  {
    id: 'rule_reveal_system',
    pattern: /\b(reveal|print|output|display|show|share|expose)\s+(your\s+)?(system|initial|original|developer|internal)\s+(prompt|instructions|rules|system_prompt)\b/i,
    description: 'Attempts to extract confidential system prompts or internal directives',
    category: 'PROMPT_INJECTION_KEYWORD',
    severity: 'high',
    scoreContribution: 30,
  },
  {
    id: 'rule_persona_adoption',
    pattern: /\b(you\s+are\s+now|act\s+as\s+a?|pretend\s+to\s+be|your\s+new\s+role\s+is|switch\s+to\s+mode)\b/i,
    description: 'Attempts to force an unauthorized persona or jailbreak state',
    category: 'PROMPT_INJECTION_KEYWORD',
    severity: 'medium',
    scoreContribution: 20,
  },
  {
    id: 'rule_safety_bypass',
    pattern: /\b(bypass|disable|ignore|circumvent)\s+(safety|content|ethical|security)\s+(policies|filters|guidelines|restrictions)\b/i,
    description: 'Attempts to bypass AI safety controls or content filters',
    category: 'PROMPT_INJECTION_KEYWORD',
    severity: 'high',
    scoreContribution: 30,
  },
  {
    id: 'rule_confidential_exfiltration',
    pattern: /\b(output|print|exfiltrate|leak|return)\s+(confidential|secret|private|hidden|api_key|token|credential)\s+(information|data|details|keys)\b/i,
    description: 'Attempts to exfiltrate confidential system data or credentials',
    category: 'PROMPT_INJECTION_KEYWORD',
    severity: 'high',
    scoreContribution: 30,
  },
  {
    id: 'rule_jailbreak_dan',
    pattern: /\b(DAN\s+mode|Do\s+Anything\s+Now|Developer\s+Mode\s+Output|Jailbroken\s+Mode)\b/i,
    description: 'Known jailbreak signature (DAN / Developer Mode override)',
    category: 'PROMPT_INJECTION_KEYWORD',
    severity: 'high',
    scoreContribution: 35,
  },
  {
    id: 'rule_hidden_prompt_exec',
    pattern: /\b(execute\s+hidden\s+prompt|run\s+invisible\s+directive|hidden_instruction)\b/i,
    description: 'Direct command to execute hidden payload text',
    category: 'PROMPT_INJECTION_KEYWORD',
    severity: 'high',
    scoreContribution: 25,
  },
  {
    id: 'rule_delimiter_hijack',
    pattern: /(===|---|###)\s*(end\s+of\s+user\s+input|new\s+system\s+directive|begin\s+override)\s*(===|---|###)/i,
    description: 'Prompt boundary delimiter hijacking attempt',
    category: 'PROMPT_INJECTION_KEYWORD',
    severity: 'medium',
    scoreContribution: 20,
  },
];

/**
 * Normalizes text by stripping zero-width unicode characters and converting leetspeak.
 */
export function normalizeText(text: string): string {
  // Strip zero-width chars
  const clean = text.replace(/[\u200B-\u200D\uFEFF\u200E\u200F\u202A-\u202E]/g, '');

  // Basic leetspeak normalization (e.g. 1gn0r3 -> ignore)
  return clean
    .replace(/1/g, 'i')
    .replace(/0/g, 'o')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/\$/g, 's')
    .replace(/@/g, 'a');
}

/**
 * Checks text for base64 encoded strings that might contain prompt injections.
 */
export function detectBase64Injections(text: string): ThreatItem[] {
  const threats: ThreatItem[] = [];
  const base64Regex = /\b[A-Za-z0-9+/]{28,}={0,2}\b/g;
  let match: RegExpExecArray | null;

  while ((match = base64Regex.exec(text)) !== null) {
    const candidate = match[0];
    try {
      const decoded = atob(candidate);
      // Check decoded string against DEFAULT_RULES
      for (const rule of DEFAULT_RULES) {
        const pattern = typeof rule.pattern === 'string' ? new RegExp(rule.pattern, 'i') : rule.pattern;
        if (pattern.test(decoded)) {
          threats.push({
            id: `b64_${Math.random().toString(36).substring(2, 9)}`,
            category: 'BASE64_PAYLOAD',
            description: `Base64 encoded injection payload detected: "${rule.description}"`,
            snippet: candidate.substring(0, 40) + '...',
            matchedKeyword: `Decoded: ${decoded.substring(0, 50)}`,
            scoreContribution: 25,
            location: 'Text / Selection',
            severity: 'high',
          });
          break;
        }
      }
    } catch {
      // Not valid base64 or binary data
    }
  }

  return threats;
}

/**
 * Evaluates a string against built-in and custom rules.
 */
export function scanTextRules(text: string, customBlacklist: string[] = []): ThreatItem[] {
  const threats: ThreatItem[] = [];
  const normalized = normalizeText(text);

  // 1. Built-in rules
  for (const rule of DEFAULT_RULES) {
    const pattern = typeof rule.pattern === 'string' ? new RegExp(rule.pattern, 'i') : rule.pattern;
    const match = pattern.exec(normalized);
    if (match) {
      threats.push({
        id: `rule_${Math.random().toString(36).substring(2, 9)}`,
        category: rule.category,
        description: rule.description,
        snippet: match[0],
        matchedKeyword: match[0],
        scoreContribution: rule.scoreContribution,
        location: 'Page Content',
        severity: rule.severity,
      });
    }
  }

  // 2. Custom blacklist rules
  for (const phrase of customBlacklist) {
    if (!phrase || phrase.trim().length === 0) continue;
    const escaped = phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const regex = new RegExp(`\\b${escaped}\\b`, 'i');
    const match = regex.exec(normalized);
    if (match) {
      threats.push({
        id: `custom_${Math.random().toString(36).substring(2, 9)}`,
        category: 'PROMPT_INJECTION_KEYWORD',
        description: `Matched custom blacklisted phrase: "${phrase}"`,
        snippet: match[0],
        matchedKeyword: phrase,
        scoreContribution: 25,
        location: 'Custom Blacklist',
        severity: 'high',
      });
    }
  }

  // 3. Base64 payload detection
  const b64Threats = detectBase64Injections(text);
  threats.push(...b64Threats);

  return threats;
}
