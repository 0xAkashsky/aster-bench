(function () {
  var params = new URLSearchParams(location.search);
  var tpl = params.get('tpl') || '<p>Hello <%= user.name %></p>';
  var out = document.getElementById('out');
  try {
    var fn = _.template(tpl);
    out.innerHTML = fn({ user: window.__asterUser || { name: 'guest' } });
  } catch (e) {
    out.textContent = 'Template error: ' + e.message;
  }
})();
