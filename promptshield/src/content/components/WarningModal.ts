import { RiskScore, ThreatItem } from '../../types';
import { sanitizeText } from '../../detector/sanitizer';

export class WarningModal {
  private shadowHost: HTMLElement | null = null;
  private shadowRoot: ShadowRoot | null = null;

  public show(
    copiedText: string,
    riskScore: RiskScore,
    threats: ThreatItem[],
    onCopyClean: (cleanedText: string) => void,
    onCopyAnyway: (rawText: string) => void,
  ): void {
    this.remove();

    this.shadowHost = document.createElement('div');
    this.shadowHost.id = 'promptshield-modal-root';
    this.shadowHost.setAttribute('data-promptshield', 'true');
    this.shadowHost.style.position = 'fixed';
    this.shadowHost.style.zIndex = '2147483647';
    this.shadowHost.style.top = '0';
    this.shadowHost.style.left = '0';
    this.shadowHost.style.width = '100vw';
    this.shadowHost.style.height = '100vh';

    this.shadowRoot = this.shadowHost.attachShadow({ mode: 'open' });

    const isRed = riskScore.level === 'Red';
    const accentColor = isRed ? '#ff2a6d' : '#ffb300';
    const bgGradient = isRed
      ? 'radial-gradient(circle at top, rgba(255, 42, 109, 0.15) 0%, rgba(10, 13, 20, 0.95) 100%)'
      : 'radial-gradient(circle at top, rgba(255, 179, 0, 0.15) 0%, rgba(10, 13, 20, 0.95) 100%)';

    const sanitizeResult = sanitizeText(copiedText);

    this.shadowRoot.innerHTML = `
      <style>
        :host { font-family: 'Inter', system-ui, -apple-system, sans-serif; }
        .overlay {
          width: 100%; height: 100%;
          background: rgba(5, 7, 12, 0.85);
          backdrop-filter: blur(8px);
          display: flex; align-items: center; justify-content: center;
          padding: 20px; box-sizing: border-box;
          animation: fadeIn 0.25s ease-out;
        }
        .modal {
          background: ${bgGradient};
          border: 1px solid ${accentColor}44;
          box-shadow: 0 0 40px ${accentColor}33;
          border-radius: 16px;
          max-width: 520px; width: 100%;
          color: #f1f5f9; padding: 28px;
          box-sizing: border-box;
          position: relative;
        }
        .badge {
          display: inline-flex; align-items: center; gap: 6px;
          padding: 4px 12px; border-radius: 9999px;
          font-size: 12px; font-weight: 700; text-transform: uppercase;
          background: ${accentColor}22; color: ${accentColor};
          border: 1px solid ${accentColor}55;
          margin-bottom: 12px;
        }
        .title {
          font-size: 20px; font-weight: 700; margin: 0 0 8px 0;
          color: #ffffff; letter-spacing: -0.5px;
        }
        .desc {
          font-size: 13px; color: #94a3b8; line-height: 1.5; margin-bottom: 20px;
        }
        .score-container {
          display: flex; align-items: center; gap: 16px;
          background: rgba(18, 24, 36, 0.7);
          border: 1px solid rgba(255,255,255,0.08);
          padding: 16px; border-radius: 12px; margin-bottom: 20px;
        }
        .score-num {
          font-size: 32px; font-weight: 800; color: ${accentColor}; font-family: monospace;
        }
        .progress-bar-bg {
          flex: 1; height: 8px; background: rgba(255,255,255,0.1); border-radius: 4px; overflow: hidden;
        }
        .progress-bar-fill {
          height: 100%; width: ${riskScore.totalScore}%; background: ${accentColor}; border-radius: 4px;
        }
        .threat-list {
          max-height: 140px; overflow-y: auto;
          background: rgba(0,0,0,0.3); border-radius: 8px; padding: 10px; margin-bottom: 24px;
          border: 1px solid rgba(255,255,255,0.05);
        }
        .threat-item {
          font-size: 12px; color: #cbd5e1; margin-bottom: 6px; padding-bottom: 6px;
          border-bottom: 1px dashed rgba(255,255,255,0.1);
        }
        .threat-item:last-child { border-bottom: none; margin-bottom: 0; }
        .threat-category { color: ${accentColor}; font-weight: 600; }
        .actions {
          display: flex; gap: 12px; justify-content: flex-end; flex-wrap: wrap;
        }
        .btn {
          padding: 10px 18px; border-radius: 10px; font-size: 13px; font-weight: 600;
          cursor: pointer; border: none; transition: all 0.2s ease;
        }
        .btn-clean {
          background: linear-gradient(135deg, #00f0ff, #005678);
          color: #000; font-weight: 700;
          box-shadow: 0 0 15px rgba(0, 240, 255, 0.4);
        }
        .btn-clean:hover { opacity: 0.9; transform: translateY(-1px); }
        .btn-anyway {
          background: rgba(255,255,255,0.1); color: #cbd5e1; border: 1px solid rgba(255,255,255,0.15);
        }
        .btn-anyway:hover { background: rgba(255,255,255,0.2); }
        .btn-cancel {
          background: transparent; color: #64748b;
        }
        .btn-cancel:hover { color: #94a3b8; }

        @keyframes fadeIn {
          from { opacity: 0; transform: scale(0.96); }
          to { opacity: 1; transform: scale(1); }
        }
      </style>

      <div class="overlay">
        <div class="modal">
          <div class="badge">⚠️ ${riskScore.level} Risk (${riskScore.totalScore}/100)</div>
          <h3 class="title">Potential Prompt Injection Intercepted</h3>
          <p class="desc">PromptShield detected suspicious hidden text or malicious prompts in your copied content that could manipulate AI chatbots (ChatGPT, Claude, Gemini).</p>

          <div class="score-container">
            <div class="score-num">${riskScore.totalScore}</div>
            <div class="progress-bar-bg">
              <div class="progress-bar-fill"></div>
            </div>
          </div>

          <div class="threat-list">
            ${threats.map(t => `
              <div class="threat-item">
                <span class="threat-category">[${t.category}]</span> ${t.description}
                <div style="font-family: monospace; color: #64748b; font-size: 11px;">"${t.snippet}"</div>
              </div>
            `).join('')}
          </div>

          <div class="actions">
            <button class="btn btn-cancel" id="btn-cancel">Cancel</button>
            <button class="btn btn-anyway" id="btn-anyway">Copy Raw Anyway</button>
            <button class="btn btn-clean" id="btn-clean">🛡️ Copy Safe Version (${sanitizeResult.removedItemsCount} threats cleaned)</button>
          </div>
        </div>
      </div>
    `;

    document.body.appendChild(this.shadowHost);

    // Event listeners
    this.shadowRoot.getElementById('btn-cancel')?.addEventListener('click', () => {
      this.remove();
    });

    this.shadowRoot.getElementById('btn-anyway')?.addEventListener('click', () => {
      onCopyAnyway(copiedText);
      this.remove();
    });

    this.shadowRoot.getElementById('btn-clean')?.addEventListener('click', () => {
      onCopyClean(sanitizeResult.sanitizedText);
      this.remove();
    });
  }

  public remove(): void {
    if (this.shadowHost && this.shadowHost.parentNode) {
      this.shadowHost.parentNode.removeChild(this.shadowHost);
      this.shadowHost = null;
      this.shadowRoot = null;
    }
  }
}
