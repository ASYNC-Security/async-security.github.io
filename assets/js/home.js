// The three pieces of the hero logo chase the pointer at different speeds, so
// they drift out of sync and settle back together.
(() => {
    const mark = document.getElementById('heroMark');
    if (!mark || !window.matchMedia('(hover: hover) and (prefers-reduced-motion: no-preference)').matches) return;

    const REACH = 34; // in SVG units; the logo is 390 wide
    const pieces = [
        { selector: '.mark-a', speed: 0.16 },
        { selector: '.mark-b', speed: 0.07 },
        { selector: '.mark-c', speed: 0.035 },
    ].map(({ selector, speed }) => ({ element: mark.querySelector(selector), speed, x: 0, y: 0 }));

    const target = { x: 0, y: 0 };
    let running = false;

    function step() {
        let moving = false;

        pieces.forEach(piece => {
            piece.x += (target.x - piece.x) * piece.speed;
            piece.y += (target.y - piece.y) * piece.speed;
            piece.element.setAttribute('transform', `translate(${piece.x.toFixed(2)} ${piece.y.toFixed(2)})`);
            moving = moving || Math.abs(target.x - piece.x) + Math.abs(target.y - piece.y) > 0.05;
        });

        running = moving;
        if (moving) requestAnimationFrame(step);
    }

    function moveTo(x, y) {
        target.x = x;
        target.y = y;
        if (!running) {
            running = true;
            requestAnimationFrame(step);
        }
    }

    window.addEventListener('pointermove', event => {
        moveTo(
            (event.clientX / window.innerWidth - 0.5) * 2 * REACH,
            (event.clientY / window.innerHeight - 0.5) * 2 * REACH
        );
    }, { passive: true });
    document.documentElement.addEventListener('pointerleave', () => moveTo(0, 0));
})();
