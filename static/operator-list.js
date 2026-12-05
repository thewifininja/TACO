const filters = document.querySelectorAll(".column-filter");
const filterForm = document.getElementById("operator-list-filters");

for (const filter of filters) {
  filter.addEventListener("toggle", () => {
    if (filter.open) {
      for (const other of filters) {
        if (other !== filter) other.open = false;
      }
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
document.addEventListener("click", (event) => {
  for (const filter of filters) {
    if (!filter.contains(event.target)) filter.open = false;
  }
});
