// Holt markierte Bereiche (data-live) regelmäßig neu, damit der Stand laufender Vorgänge ohne Neuladen sichtbar ist.
(function () {
  document.querySelectorAll("[data-live]").forEach(function (box) {
    var interval = Number(box.dataset.interval) || 5000;
    var timer = null, busy = false, stopped = false;
    var note = document.createElement("p");
    note.className = "live-note small";
    note.setAttribute("role", "status");
    note.hidden = true;
    box.after(note);

    function say(text) {
      note.textContent = text;
      note.hidden = !text;
    }
    function follow() {
      var log = box.querySelector("[data-follow]");
      if (log) log.scrollTop = log.scrollHeight;
    }
    function show(html) {
      var old = box.querySelector("[data-follow]");
      // Nur mitlaufen, wenn das Protokoll ganz unten steht. Wer hochscrollt, behält seine Stelle.
      var atEnd = !old || old.scrollHeight - old.scrollTop - old.clientHeight < 20;
      var top = old ? old.scrollTop : 0;
      box.innerHTML = html;
      var log = box.querySelector("[data-follow]");
      if (log && !atEnd) log.scrollTop = top; else follow();
    }
    function schedule() {
      clearTimeout(timer);
      if (!stopped) timer = setTimeout(load, interval);
    }
    function load() {
      if (busy || stopped) return;
      if (document.hidden) return; // geht beim Zurückkehren auf den Tab weiter
      busy = true;
      fetch(box.dataset.live, { cache: "no-store" }).then(function (r) {
        if (r.status === 401) {
          stopped = true;
          say("Die Anmeldung ist abgelaufen. Bitte die Seite neu laden.");
          return;
        }
        if (!r.ok) throw new Error("HTTP " + r.status);
        var state = r.headers.get("X-Live-State");
        if (state && state !== box.dataset.state) { // gestartet oder beendet: ganze Seite neu aufbauen
          stopped = true;
          location.reload();
          return;
        }
        return r.text().then(function (html) { show(html); say(""); });
      }).catch(function () {
        say("Keine Verbindung zum Portal, neuer Versuch läuft. Der Patchlauf selbst ist davon nicht betroffen.");
      }).finally(function () {
        busy = false;
        schedule();
      });
    }
    document.addEventListener("visibilitychange", function () { if (!document.hidden) load(); });
    follow();
    schedule();
  });
})();
