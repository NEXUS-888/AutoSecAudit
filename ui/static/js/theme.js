/* Light and dark theme. The saved choice is applied in the page head, before the first paint. */
var THEME_ICONS = {
    light: '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>',
    dark: '<circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/>'
};

function updateThemeIcon(theme) {
    var icon = document.getElementById('themeIcon');
    if (icon) icon.innerHTML = THEME_ICONS[theme === 'light' ? 'light' : 'dark'];
}

function toggleTheme() {
    var root = document.documentElement;
    var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    root.setAttribute('data-theme', next);
    localStorage.setItem('autosec-theme', next);
    updateThemeIcon(next);
}

updateThemeIcon(document.documentElement.getAttribute('data-theme'));


/* Menus close when you click elsewhere or press Escape. */
document.addEventListener('click', function (e) {
    document.querySelectorAll('.menu[open]').forEach(function (menu) { if (!menu.contains(e.target)) menu.open = false; });
});
document.addEventListener('keydown', function (e) {
    var menu = e.key === 'Escape' && document.querySelector('.menu[open]');
    if (menu) { menu.open = false; menu.querySelector('summary').focus(); }
});
