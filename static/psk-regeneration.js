const approval = document.querySelector("[data-regeneration-approval]");

if (approval) {
  const time = approval.elements.run_at;
  const iso = approval.elements.run_at_iso;
  const hint = approval.querySelector("[data-time-zone]");
  hint.textContent = Intl.DateTimeFormat().resolvedOptions().timeZone;
  approval.addEventListener("submit", () => {
    const date = new Date(time.value);
    iso.value = time.value && !Number.isNaN(date.getTime()) ? date.toISOString() : "";
  });
}
