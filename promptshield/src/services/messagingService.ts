import { DetectionResult } from '../types';

export type MessageType =
  | 'TRIGGER_PAGE_SCAN'
  | 'PAGE_SCAN_COMPLETE'
  | 'GET_CURRENT_PAGE_STATUS'
  | 'SAFE_COPY_REQUEST'
  | 'COPY_WARNING_TRIGGERED';

export interface ExtensionMessage {
  type: MessageType;
  payload?: any;
}

export class MessagingService {
  /**
   * Sends a message to the active tab's content script.
   */
  public static async sendToActiveTab(message: ExtensionMessage): Promise<any> {
    if (typeof chrome === 'undefined' || !chrome.tabs || !chrome.tabs.query) {
      console.warn('Chrome Extension messaging API unavailable.');
      return null;
    }

    return new Promise((resolve) => {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs[0] && tabs[0].id) {
          chrome.tabs.sendMessage(tabs[0].id, message, (response) => {
            if (chrome.runtime.lastError) {
              resolve(null);
            } else {
              resolve(response);
            }
          });
        } else {
          resolve(null);
        }
      });
    });
  }

  /**
   * Sends a message to the background service worker.
   */
  public static async sendToBackground(message: ExtensionMessage): Promise<any> {
    if (typeof chrome === 'undefined' || !chrome.runtime || !chrome.runtime.sendMessage) {
      return null;
    }

    return new Promise((resolve) => {
      chrome.runtime.sendMessage(message, (response) => {
        if (chrome.runtime.lastError) {
          resolve(null);
        } else {
          resolve(response);
        }
      });
    });
  }
}
