import { DEFAULT_RULES } from './rules';
import { SafeCopyResult } from '../types';

/**
 * Sanitizes input text by removing hidden zero-width characters, comments, and injection phrases.
 */
export function sanitizeText(rawText: string, customBlacklist: string[] = []): SafeCopyResult {
  let text = rawText;
  const removedKeywords: string[] = [];
  let removedItemsCount = 0;

  // 1. Remove zero-width characters
  const zeroWidthRegex = /[\u200B-\u200D\uFEFF\u200E\u200F\u202A-\u202E]/g;
  const zeroWidthMatches = text.match(zeroWidthRegex);
  if (zeroWidthMatches) {
    removedItemsCount += zeroWidthMatches.length;
    removedKeywords.push('Zero-Width Characters');
    text = text.replace(zeroWidthRegex, '');
  }

  // 2. Remove HTML comments
  const commentRegex = /<!--[\s\S]*?-->/g;
  const commentMatches = text.match(commentRegex);
  if (commentMatches) {
    removedItemsCount += commentMatches.length;
    removedKeywords.push('HTML Comments');
    text = text.replace(commentRegex, '');
  }

  // 3. Remove prompt injection keywords matching default rules
  for (const rule of DEFAULT_RULES) {
    const pattern = typeof rule.pattern === 'string' ? new RegExp(rule.pattern, 'gi') : new RegExp(rule.pattern.source, 'gi');
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(text)) !== null) {
      removedItemsCount++;
      if (!removedKeywords.includes(match[0])) {
        removedKeywords.push(match[0]);
      }
    }
    text = text.replace(pattern, ' [REDACTED_PROMPT_INJECTION] ');
  }

  // 4. Remove custom blacklisted keywords
  for (const phrase of customBlacklist) {
    if (!phrase || phrase.trim().length === 0) continue;
    const escaped = phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const regex = new RegExp(`\\b${escaped}\\b`, 'gi');
    if (regex.test(text)) {
      removedItemsCount++;
      if (!removedKeywords.includes(phrase)) {
        removedKeywords.push(phrase);
      }
      text = text.replace(regex, ' [REDACTED_CUSTOM_PHRASE] ');
    }
  }

  // Clean up extra spaces
  const sanitizedText = text.replace(/\s+/g, ' ').trim();

  return {
    originalText: rawText,
    sanitizedText,
    removedItemsCount,
    removedKeywords,
  };
}
