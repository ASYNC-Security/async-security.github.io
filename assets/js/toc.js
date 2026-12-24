// Behaviour for the inline table of contents written in each post (.toc-container)
// and the floating copy of it shown on wide screens (#miniToc).

// Below this width the open panel would cover the article, so it starts minimised.
const MINI_TOC_ROOMY = window.matchMedia('(min-width: 1620px)');

// How far below the top of the viewport a heading counts as reached. Must be
// larger than the headings' scroll-margin-top so a clicked heading qualifies.
const ACTIVE_OFFSET = 24;

function toggleToc() {
    const content = document.getElementById('tocContent');
    const button = document.querySelector('.toc-toggle');
    const expanded = content.classList.toggle('expanded');

    button.classList.toggle('expanded', expanded);
    button.setAttribute('aria-expanded', String(expanded));
}

function setMiniTocMinimized(minimized) {
    const miniToc = document.getElementById('miniToc');

    miniToc.classList.toggle('minimized', minimized);
    miniToc.querySelector('.mini-toc-minimize').setAttribute('aria-expanded', String(!minimized));

    if (!minimized) {
        revealActiveLink();
    }
}

function toggleMiniToc() {
    setMiniTocMinimized(!document.getElementById('miniToc').classList.contains('minimized'));
}

function initToc() {
    const inlineToc = document.getElementById('tocContent');
    const inlineToggle = document.querySelector('.toc-toggle');

    if (inlineToc && inlineToggle) {
        inlineToggle.setAttribute('aria-expanded', 'false');
        inlineToggle.setAttribute('aria-controls', 'tocContent');
    }

    const list = inlineToc && inlineToc.querySelector('a')
        ? cloneInlineToc(inlineToc)
        : buildTocFromHeadings();

    if (!list) return;

    document.getElementById('miniTocContent').appendChild(list);
    setMiniTocMinimized(!MINI_TOC_ROOMY.matches);
    MINI_TOC_ROOMY.addEventListener('change', event => setMiniTocMinimized(!event.matches));
    document.getElementById('miniToc').classList.add('visible');

    setupActiveHighlighting(list.querySelectorAll('a'));
}

function cloneInlineToc(inlineToc) {
    const clone = inlineToc.cloneNode(true);
    clone.classList.remove('toc-content', 'expanded');
    clone.removeAttribute('id');
    return clone;
}

function buildTocFromHeadings() {
    const headings = Array.from(document.querySelectorAll('section h2, section h3, section h4'))
        .filter(heading => heading.textContent.trim());

    if (headings.length === 0) return null;

    const ul = document.createElement('ul');

    headings.forEach((heading, index) => {
        if (!heading.id) {
            heading.id = `heading-${index}`;
        }

        const li = document.createElement('li');
        const a = document.createElement('a');
        a.href = `#${heading.id}`;
        a.textContent = heading.textContent;

        li.appendChild(a);
        ul.appendChild(li);
    });

    return ul;
}

// Scrolls only the panel, never the page.
function revealActiveLink() {
    const panel = document.getElementById('miniTocContent');
    const link = panel.querySelector('a.active');
    if (!link) return;

    const panelRect = panel.getBoundingClientRect();
    const linkRect = link.getBoundingClientRect();

    if (linkRect.top < panelRect.top || linkRect.bottom > panelRect.bottom) {
        panel.scrollTop += linkRect.top - panelRect.top - (panelRect.height - linkRect.height) / 2;
    }
}

function setupActiveHighlighting(links) {
    const targets = Array.from(links)
        .map(link => ({ link, element: elementForHash(link.hash) }))
        .filter(target => target.element);

    if (targets.length === 0) return;

    let activeLink = null;
    // The section the reader jumped to. It stays highlighted until they scroll
    // themselves, even if the page is too short to bring its heading to the top.
    let jumpTarget = null;

    function elementForHash(hash) {
        if (!hash) return null;
        try {
            return document.getElementById(decodeURIComponent(hash.slice(1)));
        } catch {
            return null;
        }
    }

    // Over the last screenful the line slides from the top of the viewport to the
    // bottom, so sections that can never reach the top still get their turn.
    function activationLine() {
        const viewport = window.innerHeight;
        const remaining = document.documentElement.scrollHeight - viewport - window.scrollY;
        const progress = Math.min(1, Math.max(0, 1 - remaining / viewport));
        return ACTIVE_OFFSET + (viewport - ACTIVE_OFFSET) * progress;
    }

    function currentTarget() {
        const line = activationLine();
        let current = null;
        let currentTop = -Infinity;

        targets.forEach(target => {
            const top = target.element.getBoundingClientRect().top;
            if (top <= line && top > currentTop) {
                current = target;
                currentTop = top;
            }
        });

        return current;
    }

    function updateActiveSection() {
        const target = jumpTarget || currentTarget();
        const link = target ? target.link : null;
        if (link === activeLink) return;

        if (activeLink) {
            activeLink.classList.remove('active');
            activeLink.removeAttribute('aria-current');
        }
        if (link) {
            link.classList.add('active');
            link.setAttribute('aria-current', 'true');
        }

        activeLink = link;
        revealActiveLink();
    }

    function jumpTo(hash) {
        const element = elementForHash(hash);
        jumpTarget = targets.find(target => target.element === element) || null;
        updateActiveSection();
    }

    function releaseJump() {
        jumpTarget = null;
    }

    let ticking = false;
    function scheduleUpdate() {
        if (ticking) return;
        ticking = true;
        requestAnimationFrame(() => {
            ticking = false;
            updateActiveSection();
        });
    }

    window.addEventListener('scroll', scheduleUpdate, { passive: true });
    window.addEventListener('resize', scheduleUpdate);
    window.addEventListener('load', scheduleUpdate);

    window.addEventListener('wheel', releaseJump, { passive: true });
    window.addEventListener('touchmove', releaseJump, { passive: true });
    window.addEventListener('pointerdown', releaseJump);
    window.addEventListener('keydown', event => {
        if (['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End', ' '].includes(event.key)) {
            releaseJump();
        }
    });

    // hashchange does not fire when the same section is chosen twice.
    document.addEventListener('click', event => {
        const link = event.target.closest('a[href^="#"]');
        if (link && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) {
            jumpTo(link.hash);
        }
    });
    window.addEventListener('hashchange', () => jumpTo(location.hash));

    jumpTo(location.hash);
}

document.addEventListener('DOMContentLoaded', initToc);
