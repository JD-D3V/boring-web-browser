// Copyright 2026 boring. BSD style license.
// Zero-dependency isolated-world article extractor for Boring Browser's
// offline article archiver & web clipper.
//
// Security & privacy invariants:
//   - Zero external assets and zero network calls.
//   - Isolated-world safe: never writes state onto window or document.
//   - NEVER reads <input>, <textarea>, <select>, or form field values (nor
//     cookies/storage), skipping all form subtrees without accessing .value.
//   - Strips scripts, styles, iframes, embeds, objects, SVGs, math, nav,
//     footer, aside, ads, dialogs, and hidden elements before serialization.
//   - Strictly bounds DOM nodes visited, nesting depth, HTML bytes, and block
//     count so pathological pages cannot exhaust renderer memory.
(function (root) {
  'use strict';

  const MAX_DOM_NODES = 25000;
  const MAX_DEPTH = 64;
  const MAX_HTML_BYTES = 524288;
  const MAX_BLOCKS = 2000;
  const MAX_TITLE_CHARS = 512;
  const MAX_BYLINE_CHARS = 256;
  const MAX_URL_CHARS = 4096;
  const MAX_IMG_DATA_URI_CHARS = 524288;

  const SKIP_TAGS = Object.freeze({
    SCRIPT: true,
    STYLE: true,
    NOSCRIPT: true,
    TEMPLATE: true,
    IFRAME: true,
    OBJECT: true,
    EMBED: true,
    SVG: true,
    MATH: true,
    CANVAS: true,
    AUDIO: true,
    VIDEO: true,
    SOURCE: true,
    TRACK: true,
    FORM: true,
    INPUT: true,
    TEXTAREA: true,
    SELECT: true,
    OPTION: true,
    OPTGROUP: true,
    BUTTON: true,
    FIELDSET: true,
    LABEL: true,
    NAV: true,
    FOOTER: true,
    ASIDE: true,
    DIALOG: true,
    MENU: true,
    APPLET: true,
    FRAME: true,
    FRAMESET: true,
    PORTAL: true,
    HEAD: true,
  });

  const ALLOWED_TAGS = Object.freeze({
    A: true,
    ABBR: true,
    ARTICLE: true,
    B: true,
    BLOCKQUOTE: true,
    BR: true,
    CAPTION: true,
    CITE: true,
    CODE: true,
    DD: true,
    DEL: true,
    DIV: true,
    DL: true,
    DT: true,
    EM: true,
    FIGCAPTION: true,
    FIGURE: true,
    H1: true,
    H2: true,
    H3: true,
    H4: true,
    H5: true,
    H6: true,
    HR: true,
    I: true,
    IMG: true,
    INS: true,
    KBD: true,
    LI: true,
    MAIN: true,
    MARK: true,
    OL: true,
    P: true,
    PRE: true,
    Q: true,
    S: true,
    SAMP: true,
    SECTION: true,
    SMALL: true,
    SPAN: true,
    STRONG: true,
    SUB: true,
    SUP: true,
    TABLE: true,
    TBODY: true,
    TD: true,
    TFOOT: true,
    TH: true,
    THEAD: true,
    TIME: true,
    TR: true,
    U: true,
    UL: true,
  });

  const VOID_TAGS = Object.freeze({
    BR: true,
    HR: true,
    IMG: true,
  });

  const BOILERPLATE_ROLES = Object.freeze({
    navigation: true,
    banner: true,
    contentinfo: true,
    complementary: true,
    search: true,
    dialog: true,
    alertdialog: true,
  });

  const BOILERPLATE_PATTERN =
    /(?:^|[\s_-])(ad|ads|advert|advertisement|sponsored|promo|cookie|consent|newsletter|subscribe|sidebar|comments?|share|social|related|recommended|breadcrumb|pagination|navbar|topbar|footer|menu|popup|modal|paywall)(?:$|[\s_-])/i;

  function getTagName(node) {
    if (!node || typeof node.tagName !== 'string') {
      return '';
    }
    return node.tagName.toUpperCase();
  }

  function getAttr(el, name) {
    if (!el || typeof el.getAttribute !== 'function') {
      return '';
    }
    const val = el.getAttribute(name);
    return typeof val === 'string' ? val : '';
  }

  function getChildNodes(node) {
    if (!node || !node.childNodes) {
      return [];
    }
    return node.childNodes;
  }

  function isElementHidden(el) {
    if (!el || el.nodeType !== 1) {
      return false;
    }
    if (el.hidden === true) {
      return true;
    }
    if (getAttr(el, 'aria-hidden').trim().toLowerCase() === 'true') {
      return true;
    }
    if (getAttr(el, 'aria-modal').trim().toLowerCase() === 'true') {
      return true;
    }
    if (el.style) {
      if (
        el.style.display === 'none' ||
        el.style.visibility === 'hidden'
      ) {
        return true;
      }
    }
    return false;
  }

  function isBoilerplateElement(el, isRoot) {
    const tag = getTagName(el);
    if (SKIP_TAGS[tag]) {
      return true;
    }
    if (isElementHidden(el)) {
      return true;
    }
    const role = getAttr(el, 'role').trim().toLowerCase();
    if (BOILERPLATE_ROLES[role]) {
      return true;
    }
    if (!isRoot && tag !== 'ARTICLE' && tag !== 'MAIN' && tag !== 'BODY') {
      const cls =
        typeof el.className === 'string' ? el.className : getAttr(el, 'class');
      const id = typeof el.id === 'string' ? el.id : getAttr(el, 'id');
      const combined = (cls + ' ' + id).trim();
      if (combined && BOILERPLATE_PATTERN.test(combined)) {
        return true;
      }
    }
    return false;
  }

  function escapeHtml(text) {
    return String(text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function cleanSingleLine(text, limit) {
    const out = String(text || '')
      .replace(/[\x00-\x1f\x7f]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    return out.length > limit ? out.slice(0, limit) : out;
  }

  function resolveSafeHttpUrl(raw, baseUrl) {
    const s = String(raw || '').trim();
    if (!s || /[\x00-\x1f\x7f]/.test(s)) {
      return '';
    }
    try {
      const parsed = baseUrl ? new URL(s, baseUrl) : new URL(s);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return '';
      }
      const href = parsed.href;
      return href.length <= MAX_URL_CHARS ? href : '';
    } catch (_err) {
      return '';
    }
  }

  function sanitizeInlineImgDataUri(raw) {
    const s = String(raw || '').trim();
    if (!s || s.length > MAX_IMG_DATA_URI_CHARS) {
      return '';
    }
    if (
      !/^data:image\/(?:png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(s)
    ) {
      return '';
    }
    return s;
  }

  // Strictly skips all form/input/script elements; never touches .value.
  function collectSafeText(node, budget) {
    if (!node || budget.nodes >= budget.maxNodes) {
      return '';
    }
    budget.nodes += 1;
    if (node.nodeType === 3) {
      return String(node.nodeValue || '');
    }
    if (node.nodeType !== 1) {
      return '';
    }
    const tag = getTagName(node);
    if (SKIP_TAGS[tag] || isElementHidden(node)) {
      return '';
    }
    const kids = getChildNodes(node);
    const parts = [];
    for (let i = 0; i < kids.length && budget.nodes < budget.maxNodes; i++) {
      parts.push(collectSafeText(kids[i], budget));
    }
    return parts.join(' ');
  }

  function scoreCandidate(el) {
    const budget = { nodes: 0, maxNodes: 4000 };
    let textLen = 0;
    let linkLen = 0;
    let blockCount = 0;
    const stack = [{ node: el, depth: 0, inLink: false }];

    while (stack.length > 0 && budget.nodes < budget.maxNodes) {
      const cur = stack.pop();
      const node = cur.node;
      if (!node) {
        continue;
      }
      budget.nodes += 1;
      if (node.nodeType === 3) {
        const len = cleanSingleLine(node.nodeValue, 4096).length;
        textLen += len;
        if (cur.inLink) {
          linkLen += len;
        }
        continue;
      }
      if (node.nodeType !== 1 || cur.depth > 32) {
        continue;
      }
      if (isBoilerplateElement(node, cur.depth === 0)) {
        continue;
      }
      const tag = getTagName(node);
      if (tag === 'P' || tag === 'PRE' || tag === 'BLOCKQUOTE') {
        blockCount += 1;
      }
      const kids = getChildNodes(node);
      for (let i = kids.length - 1; i >= 0; i--) {
        stack.push({
          node: kids[i],
          depth: cur.depth + 1,
          inLink: cur.inLink || tag === 'A',
        });
      }
    }

    if (textLen < 40) {
      return 0;
    }
    const linkDensity = linkLen / Math.max(1, textLen);
    return textLen * (1 - Math.min(0.85, linkDensity)) + blockCount * 30;
  }

  function queryAll(rootNode, selector) {
    if (!rootNode || typeof rootNode.querySelectorAll !== 'function') {
      return [];
    }
    return rootNode.querySelectorAll(selector) || [];
  }

  function findMainArticleRoot(doc) {
    if (!doc) {
      return null;
    }
    const prioritySelectors = [
      { sel: 'article', boost: 1.25 },
      { sel: '[role="main"]', boost: 1.15 },
      { sel: 'main', boost: 1.15 },
    ];

    let best = null;
    let bestScore = 0;

    for (let s = 0; s < prioritySelectors.length; s++) {
      const candidates = queryAll(doc, prioritySelectors[s].sel);
      for (let i = 0; i < candidates.length; i++) {
        if (isElementHidden(candidates[i])) {
          continue;
        }
        const score =
          scoreCandidate(candidates[i]) * prioritySelectors[s].boost;
        if (score > bestScore) {
          bestScore = score;
          best = candidates[i];
        }
      }
      if (best && bestScore >= 120) {
        return best;
      }
    }

    const containers = queryAll(doc, 'section, div');
    for (let j = 0; j < containers.length && j < 400; j++) {
      if (isBoilerplateElement(containers[j], false)) {
        continue;
      }
      const score = scoreCandidate(containers[j]);
      if (score > bestScore) {
        bestScore = score;
        best = containers[j];
      }
    }

    if (best) {
      return best;
    }
    return doc.body || null;
  }

  function findMetaContent(doc, attrName, attrVal) {
    const metas = queryAll(doc, 'meta');
    const target = attrVal.toLowerCase();
    for (let i = 0; i < metas.length; i++) {
      if (getAttr(metas[i], attrName).toLowerCase() === target) {
        const content = getAttr(metas[i], 'content');
        if (content) {
          return content;
        }
      }
    }
    return '';
  }

  function findFirstSafeElementByTag(rootEl, tagName) {
    if (!rootEl) {
      return null;
    }
    const stack = [rootEl];
    let visited = 0;
    while (stack.length > 0 && visited < 4000) {
      const node = stack.pop();
      visited += 1;
      if (!node || node.nodeType !== 1) {
        continue;
      }
      if (isBoilerplateElement(node, node === rootEl)) {
        continue;
      }
      if (getTagName(node) === tagName) {
        return node;
      }
      const kids = getChildNodes(node);
      for (let i = kids.length - 1; i >= 0; i--) {
        stack.push(kids[i]);
      }
    }
    return null;
  }

  function extractByline(doc, rootEl) {
    const fromMeta =
      findMetaContent(doc, 'name', 'author') ||
      findMetaContent(doc, 'property', 'article:author');
    if (fromMeta) {
      return cleanSingleLine(fromMeta, MAX_BYLINE_CHARS);
    }
    if (!rootEl) {
      return '';
    }
    const stack = [rootEl];
    let visited = 0;
    while (stack.length > 0 && visited < 4000) {
      const node = stack.pop();
      visited += 1;
      if (!node || node.nodeType !== 1) {
        continue;
      }
      if (isBoilerplateElement(node, node === rootEl)) {
        continue;
      }
      const rel = getAttr(node, 'rel').trim().toLowerCase();
      const itemprop = getAttr(node, 'itemprop').trim().toLowerCase();
      const cls =
        typeof node.className === 'string'
          ? node.className
          : getAttr(node, 'class');
      if (rel === 'author' || itemprop === 'author' || /\bbyline\b/i.test(cls)) {
        const txt = cleanSingleLine(
          collectSafeText(node, { nodes: 0, maxNodes: 256 }),
          MAX_BYLINE_CHARS
        );
        if (txt) {
          return txt;
        }
      }
      const kids = getChildNodes(node);
      for (let i = kids.length - 1; i >= 0; i--) {
        stack.push(kids[i]);
      }
    }
    return '';
  }

  function extractArticle(doc, options) {
    const opts = options || {};
    const maxNodes =
      typeof opts.maxNodes === 'number' && opts.maxNodes > 0
        ? Math.min(opts.maxNodes, MAX_DOM_NODES)
        : MAX_DOM_NODES;
    const maxDepth =
      typeof opts.maxDepth === 'number' && opts.maxDepth > 0
        ? Math.min(opts.maxDepth, MAX_DEPTH)
        : MAX_DEPTH;
    const maxHtmlBytes =
      typeof opts.maxHtmlBytes === 'number' && opts.maxHtmlBytes > 0
        ? Math.min(opts.maxHtmlBytes, MAX_HTML_BYTES)
        : MAX_HTML_BYTES;

    const rawUrl =
      typeof opts.url === 'string'
        ? opts.url
        : doc && doc.location && typeof doc.location.href === 'string'
          ? doc.location.href
          : '';
    const safeUrl = resolveSafeHttpUrl(rawUrl, '');
    const mainRoot = findMainArticleRoot(doc);

    let title = cleanSingleLine(
      findMetaContent(doc, 'property', 'og:title') ||
        findMetaContent(doc, 'name', 'twitter:title') ||
        (doc && typeof doc.title === 'string' ? doc.title : ''),
      MAX_TITLE_CHARS
    );
    if (!title && mainRoot) {
      const h1 = findFirstSafeElementByTag(mainRoot, 'H1');
      if (h1) {
        title = cleanSingleLine(
          collectSafeText(h1, { nodes: 0, maxNodes: 256 }),
          MAX_TITLE_CHARS
        );
      }
    }

    const byline = extractByline(doc, mainRoot);

    const htmlChunks = [];
    let htmlBytes = 0;
    let nodeCount = 0;
    let truncated = false;
    const blocks = [];

    function emit(chunk) {
      if (truncated || !chunk) {
        return;
      }
      if (htmlBytes + chunk.length > maxHtmlBytes) {
        truncated = true;
        return;
      }
      htmlChunks.push(chunk);
      htmlBytes += chunk.length;
    }

    function recordBlock(tag, node) {
      if (blocks.length >= MAX_BLOCKS) {
        return;
      }
      const txt = cleanSingleLine(
        collectSafeText(node, { nodes: 0, maxNodes: 512 }),
        2048
      );
      if (!txt && tag !== 'HR') {
        return;
      }
      if (/^H[1-6]$/.test(tag)) {
        blocks.push({
          type: 'heading',
          level: Number(tag.charAt(1)),
          text: txt,
        });
      } else if (tag === 'P') {
        blocks.push({ type: 'paragraph', text: txt });
      } else if (tag === 'BLOCKQUOTE') {
        blocks.push({ type: 'blockquote', text: txt });
      } else if (tag === 'PRE') {
        blocks.push({ type: 'code', text: txt });
      } else if (tag === 'LI') {
        blocks.push({ type: 'list_item', text: txt });
      } else if (tag === 'HR') {
        blocks.push({ type: 'hr' });
      }
    }

    function walkAndSerialize(node, depth, isRoot) {
      if (!node || truncated) {
        return;
      }
      if (nodeCount >= maxNodes || depth > maxDepth) {
        truncated = true;
        return;
      }
      nodeCount += 1;

      if (node.nodeType === 3) {
        const val = String(node.nodeValue || '');
        if (val) {
          emit(escapeHtml(val));
        }
        return;
      }
      if (node.nodeType !== 1) {
        return;
      }
      if (isBoilerplateElement(node, isRoot)) {
        return;
      }

      const tag = getTagName(node);
      const lower = tag.toLowerCase();
      const allowed = !!ALLOWED_TAGS[tag];

      if (tag === 'IMG') {
        const safeSrc = sanitizeInlineImgDataUri(getAttr(node, 'src'));
        if (!safeSrc) {
          return;
        }
        const alt = cleanSingleLine(getAttr(node, 'alt'), 512);
        emit(
          '<img src="' +
            safeSrc +
            '"' +
            (alt ? ' alt="' + escapeHtml(alt) + '"' : '') +
            '>'
        );
        return;
      }

      if (
        /^H[1-6]$/.test(tag) ||
        tag === 'P' ||
        tag === 'BLOCKQUOTE' ||
        tag === 'PRE' ||
        tag === 'LI' ||
        tag === 'HR'
      ) {
        recordBlock(tag, node);
      }

      if (allowed) {
        let open = '<' + lower;
        if (tag === 'A') {
          const href = resolveSafeHttpUrl(getAttr(node, 'href'), safeUrl);
          if (href) {
            open += ' href="' + escapeHtml(href) + '"';
          }
        } else if (tag === 'TD' || tag === 'TH') {
          const cs = parseInt(getAttr(node, 'colspan'), 10);
          const rs = parseInt(getAttr(node, 'rowspan'), 10);
          if (cs > 1 && cs <= 64) {
            open += ' colspan="' + cs + '"';
          }
          if (rs > 1 && rs <= 64) {
            open += ' rowspan="' + rs + '"';
          }
        } else if (tag === 'OL') {
          const st = parseInt(getAttr(node, 'start'), 10);
          if (st >= 0 && st <= 100000 && st !== 1) {
            open += ' start="' + st + '"';
          }
        } else if (tag === 'CODE') {
          const cls =
            typeof node.className === 'string'
              ? node.className
              : getAttr(node, 'class');
          const m = /(?:^|\s)((?:language|lang)-[a-z0-9_+#-]{1,32})(?:\s|$)/i.exec(
            cls
          );
          if (m) {
            open += ' class="' + escapeHtml(m[1].toLowerCase()) + '"';
          }
        }
        open += '>';
        emit(open);
        if (VOID_TAGS[tag]) {
          return;
        }
      }

      const kids = getChildNodes(node);
      for (let i = 0; i < kids.length && !truncated; i++) {
        walkAndSerialize(kids[i], depth + 1, false);
      }

      if (allowed && !VOID_TAGS[tag]) {
        emit('</' + lower + '>');
      }
    }

    if (mainRoot) {
      walkAndSerialize(mainRoot, 0, true);
    }

    const html = htmlChunks.join('');
    const plainText = html.replace(/<[^>]+>/g, '').trim();

    return {
      ok: plainText.length > 0,
      title: title,
      byline: byline,
      url: safeUrl,
      html: html,
      blocks: blocks,
      truncated: truncated,
      nodeCount: nodeCount,
    };
  }

  const api = Object.freeze({
    MAX_DOM_NODES: MAX_DOM_NODES,
    MAX_DEPTH: MAX_DEPTH,
    MAX_HTML_BYTES: MAX_HTML_BYTES,
    MAX_BLOCKS: MAX_BLOCKS,
    SKIP_TAGS: SKIP_TAGS,
    extractArticle: extractArticle,
    findMainArticleRoot: findMainArticleRoot,
    resolveSafeHttpUrl: resolveSafeHttpUrl,
    sanitizeInlineImgDataUri: sanitizeInlineImgDataUri,
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else if (typeof root === 'object' && root !== null && root.document) {
    return extractArticle(root.document);
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
