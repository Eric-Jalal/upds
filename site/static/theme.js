// The page follows the system's light or dark setting. This lets a reader choose the other one,
// and remembers the choice in this browser only.
(function () {
  var root = document.documentElement, key = "upds-theme", chosen = null;
  try {
    chosen = new URLSearchParams(location.search).get("theme") || localStorage.getItem(key);
  } catch (e) {}
  if (chosen === "light" || chosen === "dark") root.dataset.theme = chosen;

  function current() {
    return root.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  }
  document.addEventListener("DOMContentLoaded", function () {
    var button = document.getElementById("theme");
    if (!button) return;
    function label() { button.textContent = current() === "dark" ? "Light" : "Dark"; }
    button.hidden = false;
    label();
    button.addEventListener("click", function () {
      var next = current() === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      try { localStorage.setItem(key, next); } catch (e) {}
      label();
    });
  });
})();
