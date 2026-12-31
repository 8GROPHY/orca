(function () {
  "use strict";
  var tip = document.getElementById("tip");
  document.addEventListener("pointermove", function (e) {
    var mark = e.target.closest && e.target.closest("[data-tip]");
    tip.hidden = !mark;
    if (!mark) return;
    tip.textContent = mark.getAttribute("data-tip");
    var x = Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 8);
    var y = e.clientY + 18 + tip.offsetHeight > window.innerHeight ? e.clientY - tip.offsetHeight - 10 : e.clientY + 18;
    tip.style.left = Math.max(8, x) + "px";
    tip.style.top = y + "px";
  });

  var q = document.getElementById("q");
  if (q) {
    var boxes = Array.prototype.slice.call(document.querySelectorAll(".filter [type=checkbox]"));
    var rules = Array.prototype.slice.call(document.querySelectorAll(".rule"));
    var total = document.querySelectorAll(".rule tbody tr").length;
    var apply = function () {
      var text = q.value.trim().toLowerCase();
      var wanted = {};
      boxes.forEach(function (b) { wanted[b.value] = b.checked; });
      var shown = 0;
      rules.forEach(function (rule) {
        var name = rule.querySelector(".what").textContent.toLowerCase();
        var left = 0;
        rule.querySelectorAll("tbody tr").forEach(function (row) {
          var match = wanted[row.getAttribute("data-priority")] && (name.indexOf(text) >= 0 || row.textContent.toLowerCase().indexOf(text) >= 0);
          row.hidden = !match;
          if (match) left++;
        });
        rule.hidden = left === 0;
        if (text && left) rule.open = true;
        shown += left;
      });
      document.getElementById("shown").textContent = shown === total ? "" : "Showing " + shown + " of " + total + " listed leads";
    };
    q.addEventListener("input", apply);
    boxes.forEach(function (b) { b.addEventListener("change", apply); });
    q.form.addEventListener("submit", function (e) { e.preventDefault(); });
    apply();
  }

  var closed = [];
  window.addEventListener("beforeprint", function () {
    closed = Array.prototype.slice.call(document.querySelectorAll("details:not([open])"));
    closed.forEach(function (d) { d.open = true; });
  });
  window.addEventListener("afterprint", function () {
    closed.forEach(function (d) { d.open = false; });
  });
})();
