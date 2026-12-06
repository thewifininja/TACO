const narrowViewport = window.matchMedia("(max-width: 820px)");
const scrollHints = [...document.querySelectorAll(".table-scroll")].map((region, index) => {
  const hint = document.createElement("p");
  hint.id = `table-scroll-hint-${index + 1}`;
  hint.className = "table-scroll-hint";
  hint.textContent = "Scroll sideways to see more columns.";
  hint.hidden = true;
  region.before(hint);
  return { region, hint };
});

if (scrollHints.length) {
  function updateScrollHints() {
    for (const { region, hint } of scrollHints) {
      const show = narrowViewport.matches && region.scrollWidth > region.clientWidth;
      hint.hidden = !show;
      if (show) {
        region.setAttribute("aria-describedby", hint.id);
      } else {
        region.removeAttribute("aria-describedby");
      }
    }
  }

  const observer = new ResizeObserver(updateScrollHints);
  for (const { region } of scrollHints) {
    observer.observe(region);
    observer.observe(region.querySelector("table"));
  }
  narrowViewport.addEventListener("change", updateScrollHints);
  updateScrollHints();
}
