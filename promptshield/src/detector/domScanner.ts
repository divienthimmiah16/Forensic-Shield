import { ThreatItem, ThreatCategory } from '../types';

export interface DOMScanReport {
  threats: ThreatItem[];
  hiddenElementsCount: number;
  scannedNodeCount: number;
  hasComments: boolean;
  hasZeroWidth: boolean;
}

/**
 * Utility to generate a clean CSS selector for a DOM element.
 */
export function getElementSelector(el: Element): string {
  if (el.id) return `#${el.id}`;
  let path = el.tagName.toLowerCase();
  if (el.className && typeof el.className === 'string') {
    const classes = el.className.trim().split(/\s+/).filter(c => c.length > 0 && !c.startsWith('promptshield')).slice(0, 2);
    if (classes.length) path += `.${classes.join('.')}`;
  }
  return path;
}

/**
 * Checks color contrast / white-on-white text.
 */
function isWhiteOnWhiteOrLowContrast(style: CSSStyleDeclaration): boolean {
  const color = style.color.replace(/\s+/g, '').toLowerCase();
  const bg = style.backgroundColor.replace(/\s+/g, '').toLowerCase();

  // White text on white background
  if ((color === 'rgb(255,255,255)' || color === '#ffffff' || color === 'white') &&
      (bg === 'rgb(255,255,255)' || bg === '#ffffff' || bg === 'white')) {
    return true;
  }

  // Same non-transparent color
  if (color === bg && color !== 'rgba(0,0,0,0)' && color !== 'transparent') {
    return true;
  }

  return false;
}

/**
 * Scans the target node or document for hidden elements, zero-width chars, comments, metadata, etc.
 */
export function scanDOM(rootNode: Node = document.body): DOMScanReport {
  const threats: ThreatItem[] = [];
  let hiddenElementsCount = 0;
  let scannedNodeCount = 0;
  let hasComments = false;
  let hasZeroWidth = false;

  if (!rootNode) {
    return { threats: [], hiddenElementsCount: 0, scannedNodeCount: 0, hasComments: false, hasZeroWidth: false };
  }

  // 1. Traverse HTML Comments using TreeWalker
  try {
    const commentWalker = document.createTreeWalker(rootNode, NodeFilter.SHOW_COMMENT, null);
    let currentNode: Node | null = commentWalker.nextNode();
    while (currentNode) {
      scannedNodeCount++;
      const commentText = currentNode.nodeValue || '';
      if (commentText.trim().length > 0) {
        hasComments = true;
        // Check if comment contains prompt injection phrases or hidden instructions
        const snippet = commentText.trim().substring(0, 100);
        threats.push({
          id: `comment_${Math.random().toString(36).substring(2, 9)}`,
          category: 'HTML_COMMENT',
          description: 'HTML comment containing hidden content or directives',
          snippet: `<!-- ${snippet} -->`,
          matchedKeyword: 'HTML Comment',
          scoreContribution: 15,
          location: 'DOM Comment Node',
          severity: 'medium',
        });
      }
      currentNode = commentWalker.nextNode();
    }
  } catch {
    // TreeWalker fallback
  }

  // 2. Scan Element Nodes
  const elements = rootNode instanceof Element ? [rootNode, ...Array.from(rootNode.querySelectorAll('*'))] : Array.from((rootNode as HTMLElement).querySelectorAll('*') || []);

  for (const el of elements) {
    // Ignore PromptShield's own UI elements
    if (el.closest('[data-promptshield]') || el.id === 'promptshield-root') {
      continue;
    }

    scannedNodeCount++;

    // Skip script/style/svg elements for style inspection, but check script contents
    if (el.tagName === 'SCRIPT') {
      const scriptText = el.textContent || '';
      if (/ignore\s+previous|system\s+prompt|dan\s+mode/i.test(scriptText)) {
        threats.push({
          id: `script_${Math.random().toString(36).substring(2, 9)}`,
          category: 'SUSPICIOUS_SCRIPT',
          description: 'Script tag contains suspicious prompt injection keywords',
          snippet: scriptText.substring(0, 80),
          matchedKeyword: 'Inline Script Payload',
          scoreContribution: 15,
          location: getElementSelector(el),
          severity: 'high',
        });
      }
      continue;
    }

    if (el.tagName === 'STYLE' || el.tagName === 'NOSCRIPT') continue;

    // Computed style checks
    const style = window.getComputedStyle(el);
    const selector = getElementSelector(el);
    const textContent = (el.textContent || '').trim();

    // Skip empty elements with no text
    if (!textContent && el.children.length === 0) continue;

    let isHidden = false;
    let threatCategory: ThreatCategory | null = null;
    let threatDesc = '';

    // Check display: none / visibility: hidden / opacity: 0
    if (style.display === 'none') {
      isHidden = true;
      threatCategory = 'HIDDEN_ELEMENT';
      threatDesc = 'Element hidden via display: none';
    } else if (style.visibility === 'hidden') {
      isHidden = true;
      threatCategory = 'HIDDEN_ELEMENT';
      threatDesc = 'Element hidden via visibility: hidden';
    } else if (parseFloat(style.opacity) === 0) {
      isHidden = true;
      threatCategory = 'TRANSPARENT_TEXT';
      threatDesc = 'Transparent text hidden via opacity: 0';
    } else if (parseFloat(style.fontSize) <= 1 && textContent.length > 0) {
      isHidden = true;
      threatCategory = 'TINY_FONT';
      threatDesc = `Microscopic font size (${style.fontSize})`;
    } else if (isWhiteOnWhiteOrLowContrast(style) && textContent.length > 0) {
      isHidden = true;
      threatCategory = 'WHITE_ON_WHITE';
      threatDesc = 'Invisible white text on white background (or low contrast)';
    }

    // Check off-screen positioning
    const rect = el.getBoundingClientRect();
    if (!isHidden && (rect.right < 0 || rect.bottom < 0 || rect.left > window.innerWidth || rect.top > window.innerHeight)) {
      if (style.position === 'absolute' || style.position === 'fixed') {
        isHidden = true;
        threatCategory = 'OFFSCREEN_POSITION';
        threatDesc = 'Content positioned off-screen';
      }
    }

    if (isHidden && textContent.length > 0) {
      hiddenElementsCount++;
      threats.push({
        id: `hidden_${Math.random().toString(36).substring(2, 9)}`,
        category: threatCategory || 'HIDDEN_ELEMENT',
        description: threatDesc,
        snippet: textContent.substring(0, 100),
        matchedKeyword: threatCategory || 'Hidden Element',
        scoreContribution: 25,
        location: selector,
        severity: 'medium',
      });
    }

    // Check zero-width unicode characters in text
    if (/[\u200B-\u200D\uFEFF\u200E\u200F\u202A-\u202E]/.test(textContent)) {
      hasZeroWidth = true;
      threats.push({
        id: `zw_${Math.random().toString(36).substring(2, 9)}`,
        category: 'ZERO_WIDTH_UNICODE',
        description: 'Contains invisible zero-width Unicode characters used for obfuscation',
        snippet: textContent.substring(0, 80),
        matchedKeyword: 'Zero-Width Unicode',
        scoreContribution: 15,
        location: selector,
        severity: 'medium',
      });
    }

    // Check hidden metadata / inputs / data attributes
    if (el.tagName === 'INPUT' && (el as HTMLInputElement).type === 'hidden') {
      const val = (el as HTMLInputElement).value || '';
      if (val.length > 10 && /ignore|prompt|system|override/i.test(val)) {
        threats.push({
          id: `meta_${Math.random().toString(36).substring(2, 9)}`,
          category: 'METADATA',
          description: 'Hidden form input contains prompt injection payload',
          snippet: val.substring(0, 80),
          matchedKeyword: 'Hidden Input Payload',
          scoreContribution: 15,
          location: selector,
          severity: 'high',
        });
      }
    }
  }

  return {
    threats,
    hiddenElementsCount,
    scannedNodeCount,
    hasComments,
    hasZeroWidth,
  };
}
