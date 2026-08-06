import { StorageService } from '../services/storageService';
import { ContentScanner } from './scanner';
import { CopyInterceptor } from './copyInterceptor';
import { sanitizeText } from '../detector/sanitizer';

console.log('[PromptShield Content Script] Loaded.');

async function initContentScript() {
  const settings = await StorageService.getSettings();

  const scanner = new ContentScanner(settings);
  scanner.start();

  CopyInterceptor.init(settings);

  // Runtime message listener for Popup requests
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (message.type === 'TRIGGER_PAGE_SCAN') {
        const result = scanner.runScan();
        sendResponse(result);
      }

      if (message.type === 'GET_CURRENT_PAGE_STATUS') {
        let result = scanner.getLastResult();
        if (!result) {
          result = scanner.runScan();
        }
        sendResponse(result);
      }

      if (message.type === 'SAFE_COPY_REQUEST') {
        const selection = window.getSelection()?.toString() || document.body.innerText;
        const sanitized = sanitizeText(selection, settings.customBlacklist);
        navigator.clipboard.writeText(sanitized.sanitizedText).then(() => {
          sendResponse({ success: true, count: sanitized.removedItemsCount });
        });
      }

      return true;
    });
  }
}

// Ensure DOM is ready before initialization
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initContentScript);
} else {
  initContentScript();
}
