function toggleToc() {
    const content = document.getElementById('tocContent');
    const button = document.querySelector('.toc-toggle');

    if (content.classList.contains('expanded')) {
        content.classList.remove('expanded');
        button.classList.remove('expanded');
        button.innerHTML = 'Table of Contents';
    } else {
        content.classList.add('expanded');
        button.classList.add('expanded');
        button.innerHTML = 'Table of Contents';
    }
}

function toggleMiniToc() {
    const miniToc = document.getElementById('miniToc');
    miniToc.classList.toggle('minimized');
}

function initMiniToc() {
    const miniToc = document.getElementById('miniToc');
    const miniTocContent = document.getElementById('miniTocContent');

    const existingToc = document.querySelector('.toc-content');

    if (existingToc && existingToc.innerHTML.trim()) {
        const tocClone = existingToc.cloneNode(true);

        tocClone.classList.remove('toc-content', 'expanded');
        tocClone.removeAttribute('id');

        const links = tocClone.querySelectorAll('a');
        links.forEach(link => {
            link.addEventListener('click', (e) => {
                e.preventDefault();
                const href = link.getAttribute('href');
                if (href && href.startsWith('#')) {
                    const targetElement = document.querySelector(href);
                    if (targetElement) {
                        targetElement.scrollIntoView({
                            behavior: 'smooth',
                            block: 'start'
                        });
                    }
                }
            });
        });

        miniTocContent.appendChild(tocClone);
        miniToc.classList.add('visible');

        setupActiveHighlighting(links);
    } else {
        generateTocFromHeadings();
    }
}

function generateTocFromHeadings() {
    const miniToc = document.getElementById('miniToc');
    const miniTocContent = document.getElementById('miniTocContent');
    const headings = document.querySelectorAll('h1, h2, h3, h4, h5, h6');

    if (headings.length === 0) {
        return;
    }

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

    miniTocContent.appendChild(ul);
    miniToc.classList.add('visible');

    ul.addEventListener('click', (e) => {
        if (e.target.tagName === 'A') {
            e.preventDefault();
            const targetId = e.target.getAttribute('href').substring(1);
            const targetElement = document.getElementById(targetId);
            if (targetElement) {
                targetElement.scrollIntoView({
                    behavior: 'smooth',
                    block: 'start'
                });
            }
        }
    });

    setupActiveHighlighting(ul.querySelectorAll('a'));
}

function setupActiveHighlighting(links) {
    const targets = Array.from(links).map(link => {
        const href = link.getAttribute('href');
        if (href && href.startsWith('#')) {
            return {
                link: link,
                element: document.querySelector(href)
            };
        }
        return null;
    }).filter(item => item && item.element);

    if (targets.length === 0) return;

    function updateActiveSection() {
        const scrollPosition = window.scrollY + 100;
        let activeTarget = null;

        targets.forEach(target => {
            if (target.element.offsetTop <= scrollPosition) {
                activeTarget = target;
            }
        });

        links.forEach(link => {
            link.classList.remove('active');
        });

        if (activeTarget) {
            activeTarget.link.classList.add('active');
        }
    }

    let ticking = false;
    window.addEventListener('scroll', () => {
        if (!ticking) {
            requestAnimationFrame(() => {
                updateActiveSection();
                ticking = false;
            });
            ticking = true;
        }
    });

    updateActiveSection();
}

document.addEventListener('DOMContentLoaded', initMiniToc);
