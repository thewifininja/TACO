const menuToggle = document.querySelector(".menu-toggle");

if (menuToggle) {
  menuToggle.hidden = false;
  menuToggle.addEventListener("click", () => {
    const expanded = menuToggle.getAttribute("aria-expanded") === "true";
    menuToggle.setAttribute("aria-expanded", String(!expanded));
  });
}
