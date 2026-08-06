import { StorageService } from '../services/storageService';
import { DetectionResult } from '../types';

console.log('[PromptShield Background Worker] Initialized.');

// Update badge color and text based on risk score
function updateBadge(result: DetectionResult) {
  if (typeof chrome === 'undefined' || !chrome.action) return;

  const score = result.riskScore.totalScore;
  const level = result.riskScore.level;

  let badgeColor = '#00e676'; // Green
  if (level === 'Yellow') badgeColor = '#ffb300';
  if (level === 'Red') badgeColor = '#ff1744';

  chrome.action.setBadgeText({ text: score > 0 ? `${score}` : '' });
  chrome.action.setBadgeBackgroundColor({ color: badgeColor });
}

// Extension installation listener
if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    console.log('[PromptShield] Extension installed successfully.');
  });
}

// Runtime message listener
if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message.type === 'PAGE_SCAN_COMPLETE') {
      const result: DetectionResult = message.payload;
      updateBadge(result);
      StorageService.addHistoryItem(result);
      sendResponse({ status: 'ACK' });
    }

    if (message.type === 'COPY_WARNING_TRIGGERED') {
      console.warn('[PromptShield Background] User attempted dangerous copy on:', message.payload.url);
      sendResponse({ status: 'ACK' });
    }

    return true;
  });
}
