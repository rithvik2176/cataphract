/* Applies the saved theme before first paint (loaded in <head>; external so the CSP needs no inline script).
   Dark is the default; the choice is remembered per browser. */
(function () {
  var t = "dark";
  try { t = localStorage.getItem("cataphract-theme") || "dark"; } catch (e) { /* storage blocked: keep the default */ }
  document.documentElement.setAttribute("data-theme", t === "light" ? "light" : "dark");
  window.CataphractTheme = {
    get: function () { return document.documentElement.getAttribute("data-theme"); },
    set: function (v) {
      document.documentElement.setAttribute("data-theme", v);
      try { localStorage.setItem("cataphract-theme", v); } catch (e) { /* not persisted */ }
    }
  };
})();
