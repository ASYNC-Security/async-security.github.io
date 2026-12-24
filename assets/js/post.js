// Reading progress, heading links, copy buttons and image zoom for posts.
(() => {
    const content = document.getElementById('postContent');
    const progress = document.getElementById('readingProgress');

    function updateProgress() {
        const rect = content.getBoundingClientRect();
        const distance = rect.height - window.innerHeight;
        const done = distance > 0 ? Math.min(1, Math.max(0, -rect.top / distance)) : 1;
        progress.style.transform = `scaleX(${done})`;
    }

    window.addEventListener('scroll', updateProgress, { passive: true });
    window.addEventListener('resize', updateProgress);
    window.addEventListener('load', updateProgress);
    updateProgress();

    content.querySelectorAll('h1[id], h2[id], h3[id], h4[id]').forEach(heading => {
        const link = document.createElement('a');
        link.className = 'heading-link';
        link.href = `#${heading.id}`;
        link.setAttribute('aria-label', `Link to section: ${heading.textContent}`);
        heading.append(link);
    });

    content.querySelectorAll('div.highlighter-rouge').forEach(block => {
        const code = block.querySelector('pre');
        if (!code) return;

        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'copy-button';
        button.textContent = 'Copy';
        button.addEventListener('click', async () => {
            try {
                await navigator.clipboard.writeText(code.textContent.replace(/\n$/, ''));
                button.textContent = 'Copied';
            } catch {
                button.textContent = 'Press Ctrl+C';
                window.getSelection().selectAllChildren(code);
            }
            setTimeout(() => { button.textContent = 'Copy'; }, 1600);
        });
        block.append(button);
    });

    // A diagram followed by a numbered list becomes a step-through: item N is
    // the caption for the image's #stepN view.
    content.querySelectorAll('.steps').forEach(steps => {
        const image = steps.querySelector('img');
        const list = steps.querySelector('ol');
        if (!image || !list) return;

        const captions = [...list.children];
        const source = image.src;
        const markers = document.createElement('div');
        markers.className = 'step-markers';
        markers.setAttribute('aria-hidden', 'true');
        markers.append(...captions.map(() => document.createElement('span')));
        let current = 0;

        async function show(index) {
            current = (index + captions.length) % captions.length;
            const shown = current;
            captions.forEach((caption, i) => caption.classList.toggle('current', i === shown));
            [...markers.children].forEach((marker, i) => marker.classList.toggle('current', i === shown));

            // Decode the next view first so that the diagram doesn't flash.
            const next = new Image();
            next.src = `${source}#step${shown + 1}`;
            await next.decode().catch(() => {});
            if (shown === current) image.src = next.src;
        }

        function arrow(name, label, offset) {
            const button = document.createElement('button');
            button.type = 'button';
            button.className = `step-arrow ${name}`;
            button.setAttribute('aria-label', label);
            button.addEventListener('click', () => show(current + offset));
            return button;
        }

        list.setAttribute('aria-live', 'polite');
        list.before(arrow('previous', 'Previous step', -1));
        list.after(arrow('next', 'Next step', 1), markers);
        steps.addEventListener('keydown', event => {
            if (event.key === 'ArrowLeft') show(current - 1);
            else if (event.key === 'ArrowRight') show(current + 1);
            else return;
            event.preventDefault();
        });
        steps.classList.add('ready');
        show(0);
    });

    const lightbox = document.getElementById('lightbox');
    const enlarged = lightbox.querySelector('img');

    content.querySelectorAll('img').forEach(image => {
        if (image.closest('a')) return;

        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'zoom-button';
        button.setAttribute('aria-label', `Enlarge image: ${image.alt}`);
        image.replaceWith(button);
        button.append(image);
        button.addEventListener('click', () => {
            enlarged.src = image.src; // currentSrc would drop the #step
            enlarged.alt = image.alt;
            lightbox.showModal();
        });
    });

    lightbox.addEventListener('click', () => lightbox.close());
})();
