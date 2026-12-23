/* Connect AI page: copy buttons and the server test. */
(function () {
    document.querySelectorAll('[data-copy]').forEach(function (button) {
        button.addEventListener('click', function () {
            var source = document.getElementById(button.dataset.copy);
            function show(message) {
                button.textContent = message;
                setTimeout(function () { button.textContent = 'Copy'; }, 1800);
            }
            function selectInstead() {
                window.getSelection().selectAllChildren(source);
                show('Selected');
            }
            if (!navigator.clipboard) return selectInstead();
            navigator.clipboard.writeText(source.textContent).then(function () { show('Copied'); }, selectInstead);
        });
    });

    var test = document.getElementById('testConnection'), result = document.getElementById('testResult');
    if (!test) return;

    function ask(triesLeft) {
        return fetch('/connect/test', { method: 'POST', headers: { 'X-CSRFToken': test.dataset.csrf, 'Accept': 'application/json' } })
            .catch(function (error) { if (!triesLeft) throw error; return ask(triesLeft - 1); });
    }

    test.addEventListener('click', function () {
        test.disabled = true;
        result.textContent = 'Starting the server';
        ask(2).then(function (response) { return response.json(); }).then(function (data) {
            result.textContent = data.ok ? 'It works. ' + data.tools + ' tools ready' : data.error;
        }).catch(function () {
            result.textContent = 'AutoSecAudit did not answer. Check that it is still running.';
        }).then(function () { test.disabled = false; });
    });
})();
