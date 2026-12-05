(function () {
  try {
    var qs = new URLSearchParams(window.location.search || "");
    var qTheme = (qs.get("theme") || "").toLowerCase();
    if (qTheme === "dark" || qTheme === "obsidian") {
      document.documentElement.setAttribute("data-theme", "dark");
      return;
    }
    if (qTheme === "ink" || qTheme === "light") {
      document.documentElement.setAttribute("data-theme", "ink");
      return;
    }
    var saved = localStorage.getItem("wnd_theme");
    if (saved === "dark" || saved === "ink") {
      document.documentElement.setAttribute("data-theme", saved);
    }
  } catch (e) {}
})();
