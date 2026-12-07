const filters = document.querySelectorAll(".column-filter");
const filterForm = document.getElementById("operator-list-filters");
let openFilter;

function positionFilter() {
  if (!openFilter?.open) return;
  const summary = openFilter.querySelector("summary");
  const menu = openFilter.querySelector(".column-filter-menu");
  const scroller = openFilter.closest(".operator-list-scroll");
  const anchor = summary.getBoundingClientRect();
  const viewport = scroller.getBoundingClientRect();
  const margin = 8;
  if (anchor.right <= Math.max(viewport.left, 0) ||
      anchor.left >= Math.min(viewport.right, document.documentElement.clientWidth) ||
      anchor.bottom <= 0 || anchor.top >= window.innerHeight) {
    openFilter.open = false;
    return;
  }

  menu.style.maxHeight = "";
  const below = window.innerHeight - anchor.bottom - margin * 2;
  const above = anchor.top - margin * 2;
  const showAbove = below < menu.offsetHeight && above > below;
  menu.style.maxHeight = `${Math.max(margin, Math.min(menu.offsetHeight, showAbove ? above : below))}px`;
  const preferredLeft = openFilter.classList.contains("column-filter-end") ? anchor.right - menu.offsetWidth : anchor.left;
  const rightEdge = document.documentElement.clientWidth - menu.offsetWidth - margin;
  menu.style.left = `${Math.max(margin, Math.min(preferredLeft, rightEdge))}px`;
  menu.style.top = `${showAbove ? anchor.top - margin - menu.offsetHeight : anchor.bottom + margin}px`;
}

for (const filter of filters) {
  filter.addEventListener("toggle", () => {
    if (filter.open) {
      for (const other of filters) {
        if (other !== filter) other.open = false;
      }
      openFilter = filter;
      positionFilter();
    }
  });
  filter.addEventListener("change", (event) => {
    if (event.target.type === "radio") filterForm.requestSubmit();
  });
  filter.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      filter.open = false;
      filter.querySelector("summary").focus();
    }
  });
}
if (filters.length) {
  document.documentElement.classList.add("floating-column-filters");
  window.addEventListener("resize", positionFilter);
  window.addEventListener("scroll", (event) => {
    if (openFilter && (!(event.target instanceof Node) || !openFilter.contains(event.target))) positionFilter();
  }, { capture: true, passive: true });
}
document.addEventListener("click", (event) => {
  for (const filter of filters) {
    if (!filter.contains(event.target)) filter.open = false;
  }
});

const listActions = document.querySelector(".list-actions");
if (listActions) {
  const trigger = listActions.querySelector("summary");
  const panel = listActions.querySelector(".list-actions-panel");

  function positionActions() {
    if (!listActions.open) return;
    const anchor = trigger.getBoundingClientRect();
    const below = window.innerHeight - anchor.bottom - 14;
    const above = anchor.top - 14;
    const opensAbove = below < panel.scrollHeight && above > below;
    listActions.classList.toggle("list-actions-above", opensAbove);
    panel.style.maxHeight = `${Math.max(0, opensAbove ? above : below)}px`;
  }

  listActions.addEventListener("toggle", positionActions);
  window.addEventListener("resize", positionActions);
  window.addEventListener("scroll", positionActions, { passive: true });
  listActions.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && listActions.open) {
      listActions.open = false;
      trigger.focus();
    }
  });
  document.addEventListener("click", (event) => {
    if (!listActions.contains(event.target)) listActions.open = false;
  });
}
