/* New scan page: target hint, mode switch, live progress, cancel. */
(function () {
    'use strict';

    var $ = function (id) { return document.getElementById(id); };
    var form = $('scanForm'), run = $('scanRun'), target = $('target');
    var csrf = form.querySelector('input[name="csrf_token"]').value;
    var STAGE_OF = {
        init: 'connect', auth: 'connect', crawling: 'test', scanning: 'test',
        processing: 'analyse', enriching: 'explain', saving: 'report', done: 'report'
    };
    var ORDER = ['connect', 'test', 'analyse', 'explain', 'report'];
    // Scanners report under their class name; anything not listed here is shown as it is
    var SCANNER_NAMES = {
        APIAbuse: 'API abuse', Auth: 'Sign-in', BOLAIdor: 'Access control', CommandInjection: 'Command injection', DirBrute: 'Exposed files',
        Misconfig: 'Server settings', Nmap: 'Open ports', OpenRedirect: 'Open redirect', PathTraversal: 'Path traversal',
        SecretExposure: 'Exposed secrets', SQLi: 'SQL injection', SSLTLS: 'TLS', SSRF: 'Request forgery', SSTI: 'Template injection', XSS: 'Cross-site scripting'
    };
    var active = null;   // the scan on screen: { id, source, poll, clock, startedAt, lastEvent, stage }

    /* Target hint. The server decides what may be scanned; this only says early what it will decide. */
    function describe(value) {
        var url;
        try { url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : 'http://' + value); } catch (e) { return null; }
        if (!url.hostname) return null;
        var host = url.hostname.replace(/^\[|\]$/g, ''), p = host.split('.').map(Number), where;
        var isIp = p.length === 4 && p.every(function (n) { return n >= 0 && n <= 255; });
        if (host === 'localhost' || host === '::1' || (isIp && p[0] === 127)) where = ['here', 'On this computer'];
        else if (isIp && (p[0] === 10 || (p[0] === 192 && p[1] === 168) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31))) where = ['private', 'Private network'];
        else if (isIp) where = ['outside', 'Not a private address, so it will be refused'];
        else where = ['name', 'Must point to a local or private address'];
        return { host: host, port: url.port || (url.protocol === 'https:' ? '443' : '80'), scope: where[0], text: where[1] };
    }

    function showScope() {
        var box = $('targetScope'), info = target.value.trim() ? describe(target.value.trim()) : null;
        box.textContent = '';
        if (!info) {
            box.textContent = target.value.trim() ? 'Enter an address such as http://127.0.0.1:8080' : 'Type an address, or pick a practice app.';
            return;
        }
        [['Host ', info.host], ['Port ', info.port]].forEach(function (pair) {
            var item = document.createElement('span'), value = document.createElement('strong');
            value.textContent = pair[1];
            item.append(pair[0], value);
            box.append(item);
        });
        var scope = document.createElement('span');
        scope.dataset.scope = info.scope;
        scope.textContent = info.text;
        box.append(scope);
    }

    function chosenProfile() { return form.querySelector('input[name="profile"]:checked'); }

    /* One sentence next to the button says what is about to happen. */
    function showSummary() {
        var info = target.value.trim() ? describe(target.value.trim()) : null, demo = $('radioDemo').checked;
        $('scanSummary').textContent = !info ? '' : demo ? 'Sample report for ' + info.host + ':' + info.port + '. Nothing is sent.'
            : chosenProfile().dataset.count + ' scanners will attack ' + info.host + ':' + info.port + '.';
    }

    function showProfile() {
        form.querySelectorAll('.note[data-profile]').forEach(function (note) { note.hidden = note.dataset.profile !== chosenProfile().value; });
        showSummary();
    }

    function showMode() {
        var demo = $('radioDemo').checked;
        form.querySelectorAll('.note[data-mode]').forEach(function (note) { note.hidden = (note.dataset.mode === 'demo') !== demo; });
        showSummary();
        $('loginDemoNote').hidden = !demo;
        $('loginOptions').querySelectorAll('input').forEach(function (input) { input.disabled = demo; });
    }

    function showRunning() {
        fetch('/api/local-targets').then(function (r) { return r.ok ? r.json() : { targets: [] }; }).then(function (data) {
            data.targets.forEach(function (t) {
                var chip = document.querySelector('.quick-target[data-url="' + t.url + '"]');
                if (!chip) return;
                chip.dataset.running = t.running;
                chip.title = t.url + (t.running ? ' is running' : ' is not running. Start it from the launch folder.');
            });
        }).catch(function () { /* the dots stay empty */ });
    }

    /* Errors before a scan starts return to the form with everything still filled in. */
    function showFormError(message) {
        run.hidden = true;
        form.hidden = false;
        var box = $('formError');
        box.textContent = message;
        box.hidden = false;
        target.focus();
        window.scrollTo(0, 0);
    }

    function clock() {
        var s = Math.floor((Date.now() - active.startedAt) / 1000);
        return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
    }

    function log(message) {
        var list = $('scanLog'), row = document.createElement('li'), time = document.createElement('time'), text = document.createElement('span');
        var atEnd = list.scrollHeight - list.scrollTop - list.clientHeight < 40;
        time.textContent = clock();
        text.textContent = message;
        row.append(time, text);
        list.append(row);
        if (atEnd) list.scrollTop = list.scrollHeight;
    }

    function setStage(name) {
        var index = ORDER.indexOf(name);
        if (index < active.stage) return;       // late messages never move the bar backwards
        active.stage = index;
        $('runStages').querySelectorAll('li').forEach(function (li, i) {
            li.dataset.state = i < index ? 'done' : i === index ? 'now' : '';
        });
    }

    /* One tile for each scanner. "SQLi finished, 4 findings (18 of 20)" fills tile 18, also when the message comes twice. */
    function showScanners(count) {
        $('runScanners').textContent = '';
        for (var i = 0; i < count; i++) {
            var tile = document.createElement('li');
            tile.textContent = 'Waiting';
            $('runScanners').append(tile);
        }
    }

    function fillScanner(message) {
        var match = /^(\w+) finished, (\d+) findings? \((\d+) of (\d+)\)$/.exec(message);
        if (!match) return;
        if ($('runScanners').children.length !== +match[4]) showScanners(+match[4]);
        var tile = $('runScanners').children[match[3] - 1], count = document.createElement('b');
        if (!tile) return;
        tile.dataset.found = +match[2] ? 'yes' : 'no';
        tile.textContent = SCANNER_NAMES[match[1]] || match[1];
        count.textContent = match[2];
        tile.append(count);
    }

    function startRun(address) {
        active = { id: null, startedAt: Date.now(), lastEvent: 0, stage: -1 };
        active.clock = setInterval(function () { $('runClock').textContent = clock(); }, 1000);
        $('formError').hidden = true;
        $('runTitle').textContent = $('radioDemo').checked ? 'Running the demo' : 'Scanning';
        $('scanStatusTarget').textContent = address;
        $('runClock').textContent = '0:00';
        $('scanLog').textContent = '';
        $('scanConsoleText').textContent = 'Starting the scan';
        $('cancelScanBtn').hidden = false;
        $('cancelScanBtn').disabled = true;
        $('cancelScanBtn').textContent = 'Cancel scan';
        $('newScanBtn').hidden = true;
        showScanners(+chosenProfile().dataset.count);
        if (window.field) window.field.sweep(true);
        form.hidden = true;
        run.hidden = false;
        setStage('connect');
        window.scrollTo(0, 0);
    }

    function stopRun() {
        if (!active) return;
        clearInterval(active.clock);
        clearInterval(active.poll);
        if (active.source) active.source.close();
        if (window.field) window.field.sweep(false);
    }

    function endRun(title, message) {
        stopRun();
        log(message);
        active = null;
        $('runTitle').textContent = title;
        $('scanConsoleText').textContent = message;
        $('cancelScanBtn').hidden = true;
        $('newScanBtn').hidden = false;
        $('newScanBtn').focus();
    }

    function openReport(name) {
        stopRun();
        window.location.href = name ? '/report/' + encodeURIComponent(name) : '/history';
    }

    function onEvent(data) {
        if (!active || data.id <= active.lastEvent) return;
        active.lastEvent = data.id;
        if (data.stage === 'cancelled') return endRun('Scan cancelled', 'Scan cancelled. No report was saved.');
        if (data.stage === 'error') return endRun('Scan failed', data.message);
        if (STAGE_OF[data.stage]) setStage(STAGE_OF[data.stage]);
        $('scanConsoleText').textContent = data.message;
        log(data.message);
        fillScanner(data.message);
        if (data.stage === 'done') openReport(data.report_name || data.detail);
    }

    /* If the event stream drops, ask for the status instead until the scan ends. */
    function pollStatus() {
        active.source.close();
        clearInterval(active.poll);
        active.poll = setInterval(function () {
            if (!active) return;
            fetch('/scan/status/' + active.id + '?after=' + active.lastEvent).then(function (r) { return r.json(); }).then(function (s) {
                (s.events || []).forEach(onEvent);
                if (!active) return;
                if (s.status === 'done') openReport(s.report_name);
                else if (s.status === 'cancelled') endRun('Scan cancelled', 'Scan cancelled. No report was saved.');
                else if (s.status === 'error' || s.error) endRun('Scan failed', s.error || 'The scan stopped unexpectedly.');
            }).catch(function () { /* the server may be restarting; try again */ });
        }, 1500);
    }

    function readJson(response) {
        return response.json().catch(function () { return {}; }).then(function (data) {
            if (!response.ok) throw new Error(data.error || 'The server refused the request (' + response.status + '). Reload the page and try again.');
            return data;
        });
    }

    /* A lost connection is tried again. The server recognises request_id, so a scan never starts twice. */
    function post(url, body, triesLeft) {
        return fetch(url, { method: 'POST', headers: { 'X-CSRFToken': csrf }, body: body }).then(readJson, function (error) {
            if (!triesLeft) throw error;
            return new Promise(function (resolve) { setTimeout(resolve, 400); }).then(function () { return post(url, body, triesLeft - 1); });
        });
    }

    form.addEventListener('submit', function (event) {
        event.preventDefault();
        var address = target.value.trim();
        if (!address || active) return;
        var body = new FormData(form);
        body.append('request_id', Date.now().toString(36) + Math.random().toString(36).slice(2));
        startRun(address);
        post('/scan/async', body, 3).then(function (data) {
            active.id = data.scan_id;
            $('cancelScanBtn').disabled = false;
            active.source = new EventSource('/scan/progress/' + data.scan_id);
            active.source.onmessage = function (event) { onEvent(JSON.parse(event.data)); };
            active.source.onerror = function () { if (active) pollStatus(); };
            // a lost connection can take 20 seconds to fail, so ask instead of waiting for that
            var run = active;
            setTimeout(function () { if (active === run && run.source.readyState !== EventSource.OPEN) pollStatus(); }, 3000);
        }).catch(function (error) {
            stopRun();
            active = null;
            showFormError(error instanceof TypeError ? 'The AutoSecAudit server did not answer. Check that it is still running.' : error.message);
        });
    });

    $('cancelScanBtn').addEventListener('click', function () {
        if (!active || !active.id) return;
        var button = this;
        button.disabled = true;
        button.textContent = 'Cancelling';
        post('/scan/cancel/' + encodeURIComponent(active.id), null, 3).then(function () {
            if (active) endRun('Scan cancelled', 'Scan cancelled. No report was saved.');
        }).catch(function (error) {
            if (!active) return;
            button.disabled = false;
            button.textContent = 'Cancel scan';
            log('Could not cancel: ' + error.message);
        });
    });

    $('newScanBtn').addEventListener('click', function () {
        run.hidden = true;
        form.hidden = false;
        target.focus();
    });

    document.querySelectorAll('.quick-target').forEach(function (chip) {
        chip.addEventListener('click', function () {
            target.value = chip.dataset.url;
            showScope();
            showSummary();
            target.focus();
        });
    });
    target.addEventListener('input', function () { $('formError').hidden = true; showScope(); showSummary(); });
    form.querySelectorAll('input[name="mode"]').forEach(function (radio) { radio.addEventListener('change', showMode); });
    form.querySelectorAll('input[name="profile"]').forEach(function (radio) { radio.addEventListener('change', showProfile); });

    showScope();
    showMode();
    showProfile();
    showRunning();
}());
