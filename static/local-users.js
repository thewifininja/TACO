const selectionForm = document.querySelector("[data-bulk-selection]");

if (selectionForm) {
  const selectAll = document.querySelector("[data-select-all]");
  const rows = [...selectionForm.elements].filter((input) => input.hasAttribute("data-select-row"));
  const submits = [...selectionForm.querySelectorAll("button")].map((button) => [button, button.textContent]);

  function updateSelection() {
    const count = rows.filter((row) => row.checked).length;
    if (selectAll) {
      selectAll.checked = rows.length > 0 && count === rows.length;
      selectAll.indeterminate = count > 0 && count < rows.length;
    }
    for (const [button, label] of submits) {
      button.disabled = count === 0;
      button.textContent = count ? `${label} (${count})` : label;
    }
  }

  if (selectAll && rows.length) {
    selectAll.addEventListener("change", () => {
      rows.forEach((row) => { row.checked = selectAll.checked; });
      updateSelection();
    });
    selectAll.hidden = false;
  }
  rows.forEach((row) => row.addEventListener("change", updateSelection));
  window.addEventListener("pageshow", updateSelection);
  updateSelection();

  const csvField = selectionForm.dataset.selectionCsv;
  if (csvField && rows.length) {
    selectionForm.addEventListener("formdata", ({ formData }) => {
      formData.delete(rows[0].name);
      formData.set(csvField, rows.filter((row) => row.checked).map((row) => row.value).join(","));
    });
  }
}
