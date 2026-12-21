(function () {
  var el = document.getElementById('share-loaded');
  if (!el) {
    el = document.createElement('span');
    el.id = 'share-loaded';
    el.style.display = 'none';
    document.body.appendChild(el);
  }
  el.textContent = 'share-ready';
})();
