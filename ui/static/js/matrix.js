/* Request tokens drift behind the page and light up around the cursor. */
(function () {
    const canvas = document.getElementById('cyberMatrixCanvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

    let width = 0, height = 0;
    let dpr = window.devicePixelRatio || 1;
    let columns = [];
    const fontSize = 13;
    const columnSpacing = 28;

    // Security payloads & bytecode tokens
    const symbols = [
        '0x7F', '0x2A', '41', '55', '54', '4F', '73', '65', '63',
        'GET', 'POST', '200', '403', 'JWT', 'SQLi', 'DAST', 'CORS',
        'CSP', 'AUTH', 'PORT:443', 'TLS1.3', 'SHA256', 'CVE', 'NVD',
        '01', 'FF', '10', '00', 'XSS', 'ROOT', 'PASS', 'NODE', 'λ', '§', 'Δ',
        '0x00', '0xFF', 'TOKEN', 'BEARER', 'COOKIE', 'REST', 'API', 'STATUS:OK'
    ];

    // Smooth mouse spotlight coordinates
    let mouseX = -1000, mouseY = -1000;
    let targetMouseX = -1000, targetMouseY = -1000;
    let isHovered = false;
    let lastTime = 0;

    function resize() {
        width = window.innerWidth;
        height = window.innerHeight;
        canvas.width = width * dpr;
        canvas.height = height * dpr;
        ctx.scale(dpr, dpr);

        const numCols = Math.floor(width / columnSpacing);
        columns = [];
        for (let i = 0; i < numCols; i++) {
            columns.push({
                x: i * columnSpacing + columnSpacing / 2,
                y: Math.random() * height,
                speed: 0.65 + Math.random() * 0.9,
                tokens: Array.from({ length: 26 }, () => ({
                    char: symbols[Math.floor(Math.random() * symbols.length)],
                    mutationTimer: Math.floor(Math.random() * 60)
                }))
            });
        }
    }

    window.addEventListener('resize', resize);
    resize();

    window.addEventListener('mousemove', (e) => {
        targetMouseX = e.clientX;
        targetMouseY = e.clientY;
        isHovered = true;
    });

    window.addEventListener('mouseleave', () => {
        isHovered = false;
    });

    function render(timestamp) {
        if (!lastTime) lastTime = timestamp;
        const delta = Math.min((timestamp - lastTime) / 1000, 0.1);
        lastTime = timestamp;

        // Smooth mouse motion
        if (isHovered) {
            mouseX += (targetMouseX - mouseX) * 0.14;
            mouseY += (targetMouseY - mouseY) * 0.14;
        } else {
            mouseX += (-1000 - mouseX) * 0.06;
            mouseY += (-1000 - mouseY) * 0.06;
        }

        ctx.clearRect(0, 0, width, height);

        const isLight = document.documentElement.getAttribute('data-theme') === 'light';
        const spotlightRadius = 260;

        ctx.font = '10px "JetBrains Mono", "SF Mono", Consolas, monospace';
        ctx.textAlign = 'center';

        for (let i = 0; i < columns.length; i++) {
            const col = columns[i];
            col.y += col.speed * 50 * delta;
            if (col.y > height + 350) {
                col.y = -180;
            }

            for (let j = 0; j < col.tokens.length; j++) {
                const token = col.tokens[j];
                const charY = (col.y - j * (fontSize + 7));
                if (charY < -30 || charY > height + 30) continue;

                // Periodic mutation
                token.mutationTimer--;
                if (token.mutationTimer <= 0) {
                    token.char = symbols[Math.floor(Math.random() * symbols.length)];
                    token.mutationTimer = 40 + Math.floor(Math.random() * 90);
                }

                const dist = Math.hypot(col.x - mouseX, charY - mouseY);

                if (dist < spotlightRadius) {
                    // Spotlight active zone: luminous, crisp cyber glow
                    const factor = Math.pow(1 - dist / spotlightRadius, 1.8);
                    const alpha = 0.08 + factor * 0.85;

                    if (isLight) {
                        ctx.fillStyle = factor > 0.55 ? `rgba(79, 70, 229, ${alpha})` : `rgba(2, 132, 199, ${alpha * 0.9})`;
                    } else {
                        ctx.fillStyle = factor > 0.55 ? `rgba(6, 182, 212, ${alpha})` : `rgba(16, 185, 129, ${alpha * 0.85})`;
                    }

                    if (factor > 0.5) {
                        ctx.shadowColor = isLight ? 'rgba(99, 102, 241, 0.45)' : 'rgba(6, 182, 212, 0.6)';
                        ctx.shadowBlur = 8;
                    } else {
                        ctx.shadowBlur = 0;
                    }

                    ctx.fillText(token.char, col.x, charY);
                    ctx.shadowBlur = 0;
                } else {
                    // Ambient resting state: ultra-clean & subtle (never overwhelming)
                    const baseAlpha = isLight ? 0.022 : 0.032;
                    ctx.fillStyle = isLight ? `rgba(100, 116, 139, ${baseAlpha})` : `rgba(148, 163, 184, ${baseAlpha})`;
                    ctx.fillText(token.char, col.x, charY);
                }
            }
        }

        requestAnimationFrame(render);
    }

    requestAnimationFrame(render);
})();
