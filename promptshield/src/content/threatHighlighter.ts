import { ThreatItem } from '../types';
import { ThreatCard } from './components/ThreatCard';

export class ThreatHighlighter {
  private static threatCardInstance = new ThreatCard();

  /**
   * Highlights suspicious nodes on the webpage.
   */
  public static highlightThreats(threats: ThreatItem[]): void {
    this.clearHighlights();

    for (const threat of threats) {
      if (!threat.snippet) continue;

      const isHigh = threat.severity === 'high';
      const borderColor = isHigh ? '#ff2a6d' : '#ffb300';
      const bgColor = isHigh ? 'rgba(255, 42, 109, 0.2)' : 'rgba(255, 179, 0, 0.2)';

      // If location is a selector, highlight that element directly
      let targetEl: Element | null = null;
      if (threat.location && threat.location.startsWith('#')) {
        targetEl = document.querySelector(threat.location);
      }

      if (!targetEl && threat.snippet) {
        // Find element containing snippet text
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
        let node: Node | null = walker.nextNode();
        while (node) {
          if (node.nodeValue && node.nodeValue.includes(threat.snippet.trim().substring(0, 20))) {
            targetEl = node.parentElement;
            break;
          }
          node = walker.nextNode();
        }
      }

      if (targetEl && !targetEl.closest('[data-promptshield]')) {
        const originalStyle = targetEl.getAttribute('style') || '';
        targetEl.setAttribute('data-promptshield-highlight', threat.id);
        (targetEl as HTMLElement).style.outline = `2px solid ${borderColor}`;
        (targetEl as HTMLElement).style.backgroundColor = bgColor;
        (targetEl as HTMLElement).style.borderRadius = '4px';
        (targetEl as HTMLElement).style.cursor = 'pointer';

        targetEl.addEventListener('click', (e) => {
          e.stopPropagation();
          e.preventDefault();
          const rect = targetEl!.getBoundingClientRect();
          this.threatCardInstance.show(threat, rect);
        });
      }
    }
  }

  /**
   * Removes all PromptShield highlights from the webpage.
   */
  public static clearHighlights(): void {
    const highlighted = document.querySelectorAll('[data-promptshield-highlight]');
    highlighted.forEach((el) => {
      el.removeAttribute('data-promptshield-highlight');
      (el as HTMLElement).style.outline = '';
      (el as HTMLElement).style.backgroundColor = '';
    });
    this.threatCardInstance.remove();
  }
}
