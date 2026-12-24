/* The traffic behind the page: requests a scan of the practice app sends, and what comes back. It is almost
   invisible until light passes over it. One light follows the cursor, a second runs down the page as you scroll,
   and while a scan is running a beam sweeps from side to side. Edges of cards near the cursor catch the light. */
(function () {
    'use strict';
    var canvas = document.getElementById('field');
    var ctx = canvas && canvas.getContext('2d');
    if (!ctx) return;

    // [request, payload, answer]. A payload turns the answer into proof, so both get their own color in the light.
    var TRAFFIC = [
        ['GET / 200'], ['GET /login 200'], ['GET /robots.txt 404'], ['GET /search?q=shoes 200'], ['HEAD /static/app.css 304'],
        ['GET /api/users/1 200'], ['OPTIONS /api/orders 204'], ['GET /view?file=sample.txt 200'], ['Host: 127.0.0.1:8080'],
        ['POST /login', "username=' OR 1=1--", '302 /dashboard'], ['GET /view', 'file=../../etc/passwd', '200 root:x:0:0:root'],
        ['GET /search', "q='", '500 syntax error at or near SELECT'], ['GET /template', 'name={{7*7}}', '200 Hello 49!'],
        ['GET /api/users/2', '', "200 another user's balance"], ['GET /.env', '', '200 JWT_SECRET=...'],
        ['GET /fetch', 'url=http://127.0.0.1', '200 SSH-2.0-OpenSSH'], ['POST /api/exec', 'command=echo', '200 AUTOSEC_RCE_TEST'],
        ['GET /redirect', 'next=https://example.com', '302'], ['Set-Cookie: session_id', '', 'without HttpOnly']
    ];
    var PITCH = 30, STRIPS = 13, RADIUS = 300;
    var still = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    var dpr, width, height, strips = [], colors = {};
    var lamp = document.createElement('canvas'), lampCtx = lamp.getContext('2d');
    var cursor = { x: 0, y: 0, tx: 0, ty: 0, level: 0, on: false };
    var scroll = { y: 0, level: 0, at: window.scrollY };
    var beam = { level: 0, on: false };
    var cards = [], keyholes = [], shift = 0, clock = 0, last = 0, frame = 0;

    function readColors() {
        var style = getComputedStyle(document.documentElement);
        ['field-rest', 'field', 'field-probe', 'field-proof'].forEach(function (name) { colors[name] = style.getPropertyValue('--' + name).trim(); });
    }

    /* Each line of traffic is drawn once, dim and lit, and then only moved. */
    function buildStrips() {
        readColors();
        strips = [];
        for (var i = 0; i < STRIPS; i++) {
            var parts = [], x = 0, pen = document.createElement('canvas').getContext('2d');
            pen.font = '400 12.5px "Spline Sans Mono", ui-monospace, Consolas, monospace';
            for (var n = 0; x < 1500; n++) {
                var line = TRAFFIC[(i * 7 + n * 5) % TRAFFIC.length];
                line.forEach(function (text, kind) {
                    if (!text) return;
                    parts.push({ text: text, x: x, color: ['field', 'field-probe', 'field-proof'][kind] });
                    x += pen.measureText(text).width + 14;
                });
                x += 58;
            }
            strips.push({ width: x, rest: draw(parts, x, 'field-rest'), lit: draw(parts, x) });
        }

        function draw(parts, w, flat) {
            var c = document.createElement('canvas'), p = c.getContext('2d');
            c.width = Math.ceil(w * dpr); c.height = PITCH * dpr;
            p.scale(dpr, dpr);
            p.font = '400 12.5px "Spline Sans Mono", ui-monospace, Consolas, monospace';
            p.textBaseline = 'middle';
            parts.forEach(function (part) { p.fillStyle = colors[flat || part.color]; p.fillText(part.text, part.x, PITCH / 2); });
            return c;
        }
    }

    /* Draw the lines that cross the box (x, y, w, h) of the window onto `pen`, whose origin is the corner of that box. */
    function lines(pen, layer, x, y, w, h) {
        for (var row = Math.floor((y + shift) / PITCH); row * PITCH - shift < y + h; row++) {
            var strip = strips[((row % STRIPS) + STRIPS) % STRIPS];
            var start = -((clock * (5 + (row * 7 % 11 + 11) % 11) + row * 397) % strip.width) - x;
            if (start > 0) start -= strip.width;
            for (; start < w; start += strip.width) {
                if (start + strip.width > 0) pen.drawImage(strip[layer], start, row * PITCH - shift - y, strip.width, PITCH);
            }
        }
    }

    function shine(x, y, radius, level) {
        if (level < 0.01) return;
        var size = radius * 2;
        lampCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
        lampCtx.globalCompositeOperation = 'source-over';
        lampCtx.clearRect(0, 0, lamp.width, lamp.height);
        lines(lampCtx, 'lit', x - radius, y - radius, size, size);
        var fade = lampCtx.createRadialGradient(radius, radius, 0, radius, radius, radius);
        fade.addColorStop(0, 'rgba(0,0,0,1)');
        fade.addColorStop(0.45, 'rgba(0,0,0,0.62)');
        fade.addColorStop(1, 'rgba(0,0,0,0)');
        lampCtx.globalCompositeOperation = 'destination-in';
        lampCtx.fillStyle = fade;
        lampCtx.fillRect(0, 0, size, size);
        ctx.globalAlpha = Math.min(1, level);
        ctx.drawImage(lamp, 0, 0, size * dpr, size * dpr, x - radius, y - radius, size, size);
        ctx.globalAlpha = 1;
    }

    function paint() {
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, width, height);
        lines(ctx, 'rest', 0, 0, width, height);
        shine(cursor.x, cursor.y, RADIUS, cursor.level);
        var half = Math.min(190, width * 0.4);
        shine(width - half * 0.7, scroll.y, half, scroll.level);
        shine(half * 0.7, height - scroll.y, half, scroll.level * 0.8);
        if (beam.level > 0.01) shine((Math.sin(clock * 1.1) * 0.5 + 0.5) * width, height * (0.5 + Math.cos(clock * 0.7) * 0.3), RADIUS, beam.level);
        if (still) shine(width * 0.86, height * 0.3, RADIUS, 0.8);
        keyholes.forEach(function (hole) {
            var box = hole.canvas.getBoundingClientRect();
            if (!box.width) return;
            hole.pen.setTransform(dpr, 0, 0, dpr, 0, 0);
            hole.pen.clearRect(0, 0, box.width, box.height);
            lines(hole.pen, 'lit', box.left, box.top, box.width, box.height);
        });
    }

    function step(now) {
        frame = requestAnimationFrame(step);
        var dt = Math.min((now - last) / 1000, 0.1);
        var busy = cursor.level > 0.01 || scroll.level > 0.01 || beam.level > 0.01;
        if (!busy && dt < 0.045) return;        // nobody is looking closely: 20 frames a second are enough
        last = now;
        clock += dt;
        var ease = 1 - Math.pow(0.0004, dt);
        cursor.x += (cursor.tx - cursor.x) * ease;
        cursor.y += (cursor.ty - cursor.y) * ease;
        cursor.level += ((cursor.on ? 1 : 0) - cursor.level) * ease * 0.6;
        beam.level += ((beam.on ? 0.9 : 0) - beam.level) * dt * 2;
        scroll.level *= Math.pow(0.2, dt);
        shift += (window.scrollY * 0.35 - shift) * ease;
        paint();
    }

    function resize() {
        dpr = Math.min(window.devicePixelRatio || 1, 2);
        width = window.innerWidth;
        height = window.innerHeight;
        canvas.width = width * dpr;
        canvas.height = height * dpr;
        lamp.width = lamp.height = RADIUS * 2 * dpr;
        keyholes = Array.from(document.querySelectorAll('canvas[data-keyhole]')).map(function (c) {
            c.width = c.clientWidth * dpr; c.height = c.clientHeight * dpr;
            return { canvas: c, pen: c.getContext('2d') };
        });
        buildStrips();
        if (still) paint();
    }

    function lightEdges() {
        cards.forEach(function (card) {
            var box = card.getBoundingClientRect();
            if (box.bottom < 0 || box.top > height) return;
            card.style.setProperty('--lx', cursor.tx - box.left + 'px');
            card.style.setProperty('--ly', cursor.ty - box.top + 'px');
        });
    }

    resize();
    window.addEventListener('resize', resize);
    new MutationObserver(function () { buildStrips(); if (still) paint(); }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { buildStrips(); if (still) paint(); });
    window.field = { sweep: function (on) { beam.on = on && !still; } };
    if (still) return;

    var waiting = false;
    window.addEventListener('pointermove', function (e) {
        if (e.pointerType === 'touch') return;
        if (!cursor.on && cursor.level < 0.05) { cursor.x = e.clientX; cursor.y = e.clientY; }
        cursor.tx = e.clientX; cursor.ty = e.clientY; cursor.on = true;
        if (waiting) return;
        waiting = true;
        requestAnimationFrame(function () { waiting = false; cards = Array.from(document.querySelectorAll('.card')); lightEdges(); });
    }, { passive: true });
    document.documentElement.addEventListener('mouseleave', function () { cursor.on = false; });
    window.addEventListener('scroll', function () {
        var room = document.documentElement.scrollHeight - height, moved = Math.abs(window.scrollY - scroll.at);
        scroll.at = window.scrollY;
        scroll.y = height * (0.12 + 0.76 * (room > 0 ? window.scrollY / room : 0));
        scroll.level = Math.min(1, scroll.level + moved / 260);
        lightEdges();
    }, { passive: true });
    document.addEventListener('visibilitychange', function () {
        cancelAnimationFrame(frame);
        if (!document.hidden) { last = performance.now(); frame = requestAnimationFrame(step); }
    });
    frame = requestAnimationFrame(step);
}());
