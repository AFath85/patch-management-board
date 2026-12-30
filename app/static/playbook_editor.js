// Playbook-Editor: Zeilenanzeige, Sprung zu Fehlerzeilen und Entwurf im Tab, falls die Sitzung beim Bearbeiten abläuft.
(function () {
  var area = document.getElementById("playbook");
  var form = document.getElementById("playbook-form");
  var cursor = document.getElementById("cursor");
  var draft = document.getElementById("draft");
  var key = "playbook-entwurf";
  var base = form.elements.base_id.value;

  function showLine() {
    var before = area.value.slice(0, area.selectionStart).split("\n");
    cursor.textContent = "Zeile " + before.length + ", Spalte " + (before[before.length - 1].length + 1);
  }
  ["keyup", "click", "input", "focus"].forEach(function (e) { area.addEventListener(e, showLine); });
  showLine();

  document.querySelectorAll("[data-goto]").forEach(function (b) {
    b.addEventListener("click", function () {
      var lines = area.value.split("\n");
      var n = Math.min(Number(b.dataset.goto), lines.length);
      var start = lines.slice(0, n - 1).join("\n").length + (n > 1 ? 1 : 0);
      area.focus();
      area.setSelectionRange(start, start + lines[n - 1].length);
      area.scrollTop = Math.max(0, (n - 5) * parseFloat(getComputedStyle(area).lineHeight));
      showLine();
    });
  });

  // Nur anbieten, wenn der Entwurf auf derselben Version beruht. Nach dem Speichern gibt es eine neue Version.
  try {
    var saved = JSON.parse(sessionStorage.getItem(key) || "null");
    if (saved && saved.base !== base) sessionStorage.removeItem(key);
    else if (saved && saved.text !== area.value) {
      draft.hidden = false;
      draft.querySelector("button").addEventListener("click", function () {
        area.value = saved.text;
        draft.hidden = true;
        showLine();
      });
    }
  } catch (e) { /* ohne sessionStorage gibt es keinen Entwurf */ }
  area.addEventListener("input", function () {
    try { sessionStorage.setItem(key, JSON.stringify({ base: base, text: area.value })); } catch (e) { /* siehe oben */ }
  });
})();
