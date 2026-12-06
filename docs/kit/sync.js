(function () {
  var KEY = "beetlebug-theme", root = document.documentElement;
  function choice() {
    try { var t = localStorage.getItem(KEY); return t == "light" || t == "dark" ? t : null; } catch (e) { return null; }
  }
  try { var c = choice(); if (c) localStorage.setItem("theme", c); else localStorage.removeItem("theme"); } catch (e) {}
  // bb.js reads Auto from an absent data-theme: at its start and on a click of its button.
  function kit() { if (!choice()) root.removeAttribute("data-theme"); }
  function docusaurus() {
    if (!root.hasAttribute("data-theme"))
      root.setAttribute("data-theme", matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  }
  document.addEventListener("DOMContentLoaded", kit);
  window.addEventListener("DOMContentLoaded", docusaurus);
  document.addEventListener("click", function (e) { if (e.target.closest && e.target.closest(".bb-theme")) kit(); }, true);
  document.addEventListener("themechange", docusaurus);
})();
