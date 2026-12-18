(function () {
  var items = Array.prototype.slice.call(document.querySelectorAll(".finding"));
  var chips = Array.prototype.slice.call(document.querySelectorAll("[data-filter]"));
  var search = document.getElementById("search");
  var shown = document.getElementById("shown");
  var empty = document.getElementById("empty");
  var expand = document.getElementById("expand");
  var collapse = document.getElementById("collapse");
  var active = "all";

  if (!search || !shown) {
    return;
  }

  function apply() {
    var query = search.value.trim().toLowerCase();
    var count = 0;
    items.forEach(function (item) {
      var matchSeverity = active === "all" || item.getAttribute("data-severity") === active;
      var text = item.getAttribute("data-text") || "";
      var matchText = !query || text.indexOf(query) !== -1;
      var visible = matchSeverity && matchText;
      item.hidden = !visible;
      if (visible) {
        count += 1;
      }
    });
    shown.textContent = String(count);
    if (empty) {
      empty.hidden = count !== 0;
    }
  }

  function setOpen(open) {
    items.forEach(function (item) {
      if (!item.hidden) {
        item.open = open;
      }
    });
  }

  chips.forEach(function (chip) {
    chip.addEventListener("click", function () {
      active = chip.getAttribute("data-filter");
      chips.forEach(function (other) {
        other.classList.toggle("active", other === chip);
      });
      apply();
    });
  });

  search.addEventListener("input", apply);
  if (expand) {
    expand.addEventListener("click", function () { setOpen(true); });
  }
  if (collapse) {
    collapse.addEventListener("click", function () { setOpen(false); });
  }
})();
