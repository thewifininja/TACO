if (document.getElementById("local-user-selection")) {
  const selectAll = document.querySelector("[data-select-all]");
  const selectionForm = document.getElementById("local-user-selection");
  const rows = [...document.querySelectorAll('input[name="users"][form="local-user-selection"]')];
  const bulkEdit = selectionForm.querySelector("button");

  function updateSelection() {
    const count = rows.filter((row) => row.checked).length;
    selectAll.checked = count === rows.length;
    selectAll.indeterminate = count > 0 && count < rows.length;
    bulkEdit.disabled = count === 0;
    bulkEdit.textContent = count ? `Bulk edit (${count})` : "Bulk edit";
  }

  selectAll.addEventListener("change", () => {
    rows.forEach((row) => { row.checked = selectAll.checked; });
    updateSelection();
  });
  rows.forEach((row) => row.addEventListener("change", updateSelection));
  selectAll.hidden = false;
  window.addEventListener("pageshow", updateSelection);
  updateSelection();
  selectionForm.addEventListener("formdata", ({ formData }) => {
    formData.delete("users");
    formData.set("selected_ids", rows.filter((row) => row.checked).map((row) => row.value).join(","));
  });
}
