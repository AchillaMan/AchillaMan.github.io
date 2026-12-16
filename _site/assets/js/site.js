(function () {
  var shell = document.getElementById('book-shell');
  var btn = document.getElementById('sidebar-toggle');
  if (!shell || !btn) return;
  btn.addEventListener('click', function () {
    var collapsed = shell.classList.toggle('sidebar-collapsed');
    btn.setAttribute('aria-expanded', String(!collapsed));
  });
})();
