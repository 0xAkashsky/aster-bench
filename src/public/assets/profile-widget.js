(function () {
  var el = document.getElementById('profile-widget');
  if (!el) {
    el = document.createElement('div');
    el.id = 'profile-widget';
    document.body.appendChild(el);
  }
  el.textContent = '';
})();
