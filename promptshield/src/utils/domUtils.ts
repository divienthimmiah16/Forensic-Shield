/**
| DOM Utility Helpers for PromptShield
*/

export function escapeRegExp(string: string): string {
  return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function truncateText(text: string, maxLength: number = 60): string {
  if (!text) return '';
  return text.length > maxLength ? text.substring(0, maxLength) + '...' : text;
}

export function isUrlWhitelisted(url: string, whitelist: string[]): boolean {
  try {
    const hostname = new URL(url).hostname;
    return whitelist.some((w) => hostname.includes(w.toLowerCase()));
  } catch {
    return false;
  }
}
