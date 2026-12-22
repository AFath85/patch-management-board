// Eigene Patch-Einstellungen ausblenden, solange das System die der Gruppe übernimmt.
// Ohne JavaScript bleiben die Felder sichtbar; der Server wertet sie dann trotzdem nicht aus.
(function () {
  var group = document.getElementById("group_id");
  var inherit = document.getElementById("group_policy");
  function update() {
    var inherited = group.value !== "" && inherit.checked;
    inherit.disabled = group.value === "";
    document.getElementById("policy_fields").hidden = inherited;
    document.getElementById("policy_inherited").hidden = !inherited;
    // ausgeblendete Felder dürfen das Absenden nicht durch ihre Validierung blockieren
    document.querySelectorAll("#policy_fields input, #policy_fields select").forEach(function (el) {
      el.disabled = inherited;
    });
  }
  group.addEventListener("change", update);
  inherit.addEventListener("change", update);
  update();
})();
