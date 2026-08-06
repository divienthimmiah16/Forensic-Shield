import { ExtensionSettings } from '../types';
import { PromptInjectionEngine } from '../detector/engine';
import { WarningModal } from './components/WarningModal';
import { MessagingService } from '../services/messagingService';

export class CopyInterceptor {
  private static modalInstance = new WarningModal();
  private static isCopyOverride = false;

  public static init(settings: ExtensionSettings): void {
    if (!settings.copyProtection) return;

    document.addEventListener('copy', (e: ClipboardEvent) => {
      // If user chose "Copy Raw Anyway", bypass interceptor once
      if (this.isCopyOverride) {
        this.isCopyOverride = false;
        return;
      }

      const selection = window.getSelection();
      const copiedText = selection ? selection.toString() : '';

      if (!copiedText || copiedText.trim().length === 0) return;

      // Scan copied text in real time
      const { riskScore, threats } = PromptInjectionEngine.scanText(copiedText, settings);

      if (riskScore.totalScore > 30 || threats.length > 0) {
        e.preventDefault();
        e.stopPropagation();

        MessagingService.sendToBackground({
          type: 'COPY_WARNING_TRIGGERED',
          payload: { url: window.location.href, riskScore, threatCount: threats.length },
        });

        // Display copy warning overlay modal
        this.modalInstance.show(
          copiedText,
          riskScore,
          threats,
          (cleanedText) => {
            // Write sanitized safe text to clipboard
            navigator.clipboard.writeText(cleanedText).then(() => {
              this.showToast('🛡️ Safe Copy saved to clipboard!');
            });
          },
          (rawText) => {
            // Write raw text to clipboard
            this.isCopyOverride = true;
            navigator.clipboard.writeText(rawText).then(() => {
              this.showToast('⚠️ Raw content copied to clipboard.');
            });
          },
        );
      }
    });
  }

  private static showToast(message: string): void {
    const toast = document.createElement('div');
    toast.setAttribute('data-promptshield', 'true');
    toast.style.position = 'fixed';
    toast.style.bottom = '24px';
    toast.style.right = '24px';
    toast.style.zIndex = '2147483647';
    toast.style.background = '#121824';
    toast.style.color = '#00f0ff';
    toast.style.border = '1px solid #00f0ff88';
    toast.style.boxShadow = '0 0 20px rgba(0, 240, 255, 0.4)';
    toast.style.padding = '12px 20px';
    toast.style.borderRadius = '10px';
    toast.style.fontFamily = 'Inter, sans-serif';
    toast.style.fontSize = '13px';
    toast.style.fontWeight = '600';
    toast.style.transition = 'all 0.3s ease';
    toast.innerText = message;

    document.body.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      setTimeout(() => toast.remove(), 300);
    }, 2500);
  }
}
