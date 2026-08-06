import { ThreatItem } from '../../types';

export class ThreatCard {
  private shadowHost: HTMLElement | null = null;
  private shadowRoot: ShadowRoot | null = null;

  public show(threat: ThreatItem, targetRect: DOMRect): void {
    this.remove();

    this.shadowHost = document.createElement('div');
    this.shadowHost.id = 'promptshield-card-root';
    this.shadowHost.setAttribute('data-promptshield', 'true');
    this.shadowHost.style.position = 'absolute';
    this.shadowHost.style.zIndex = '2147483646';

    // Position popover near highlighted element
    const top = targetRect.bottom + window.scrollY + 8;
    const left = Math.max(10, Math.min(targetRect.left + window.scrollX, window.innerWidth - 340));

    this.shadowHost.style.top = `${top}px`;
    this.shadowHost.style.left = `${left}px`;

    this.shadowRoot = this.shadowHost.attachShadow({ mode: 'open' });

    const isHigh = threat.severity === 'high';
    const accentColor = isHigh ? '#ff2a6d' : '#ffb300';

    this.shadowRoot.innerHTML = `
      <style>
        :host { font-family: 'Inter', system-ui, sans-serif; }
        .card {
          width: 320px;
          background: #121824;
          border: 1px solid ${accentColor}66;
          box-shadow: 0 10px 30px rgba(0,0,0,0.5), 0 0 15px ${accentColor}22;
          border-radius: 12px;
          color: #f1f5f9;
          padding: 16px;
          box-sizing: border-box;
          animation: popIn 0.2s cubic-bezier(0.16, 1, 0.3, 1);
        }
        .header {
          display: flex; align-items: center; justify-content: space-between;
          margin-bottom: 10px; border-bottom: 1px solid rgba(255,255,255,0.08);
          padding-bottom: 8px;
        }
        .title {
          font-size: 13px; font-weight: 700; color: ${accentColor};
          display: flex; align-items: center; gap: 6px; text-transform: uppercase;
        }
        .close-btn {
          background: none; border: none; color: #64748b; font-size: 16px;
          cursor: pointer; padding: 0 4px; line-height: 1;
        }
        .close-btn:hover { color: #f1f5f9; }
        .row {
          font-size: 12px; margin-bottom: 8px; color: #cbd5e1;
        }
        .label {
          color: #64748b; font-size: 11px; text-transform: uppercase; font-weight: 600;
          display: block; margin-bottom: 2px;
        }
        .snippet {
          background: rgba(0,0,0,0.4); font-family: monospace; padding: 6px 8px;
          border-radius: 6px; font-size: 11px; color: #38bdf8; word-break: break-all;
          border: 1px solid rgba(255,255,255,0.05);
        }
        .badge {
          background: ${accentColor}22; color: ${accentColor}; padding: 2px 6px;
          border-radius: 4px; font-size: 11px; font-weight: 700; float: right;
        }

        @keyframes popIn {
          from { opacity: 0; transform: translateY(-6px) scale(0.98); }
          to { opacity: 1; transform: translateY(0) scale(1); }
        }
      </style>

      <div class="card">
        <div class="header">
          <div class="title">
            🛡️ PromptShield Threat
          </div>
          <span class="badge">+${threat.scoreContribution} Risk</span>
          <button class="close-btn" id="card-close">&times;</button>
        </div>

        <div class="row">
          <span class="label">Category & Reason</span>
          <strong>[${threat.category}]</strong> ${threat.description}
        </div>

        <div class="row">
          <span class="label">Detected Content Snippet</span>
          <div class="snippet">${threat.snippet}</div>
        </div>

        <div class="row" style="margin-bottom:0;">
          <span class="label">DOM Selector Location</span>
          <code style="color:#94a3b8; font-size:11px;">${threat.location}</code>
        </div>
      </div>
    `;

    document.body.appendChild(this.shadowHost);

    this.shadowRoot.getElementById('card-close')?.addEventListener('click', () => {
      this.remove();
    });

    // Dismiss card when clicking outside
    const dismissHandler = (e: MouseEvent) => {
      if (this.shadowHost && !this.shadowHost.contains(e.target as Node)) {
        this.remove();
        document.removeEventListener('click', dismissHandler);
      }
    };
    setTimeout(() => {
      document.addEventListener('click', dismissHandler);
    }, 100);
  }

  public remove(): void {
    if (this.shadowHost && this.shadowHost.parentNode) {
      this.shadowHost.parentNode.removeChild(this.shadowHost);
      this.shadowHost = null;
      this.shadowRoot = null;
    }
  }
}
