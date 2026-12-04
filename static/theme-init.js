(function () {
  try {
    var saved = localStorage.getItem("wnd_theme");
    if (saved === "dark" || saved === "ink") {
      document.documentElement.setAttribute("data-theme", saved);
    }
  } catch (e) {}
})();
