for (const controls of document.querySelectorAll("[data-inline-psk]")) {
  const field = controls.querySelector("input[readonly]");
  const button = controls.querySelector("button");
  const status = controls.querySelector("[role=status]");
  let pending = null;

  const hide = () => {
    pending?.abort();
    pending = null;
    field.value = field.defaultValue;
    button.disabled = false;
    button.title = "Reveal PSK";
    button.setAttribute("aria-pressed", "false");
    controls.classList.remove("is-revealed");
    status.textContent = "";
  };

  button.hidden = false;
  window.addEventListener("pagehide", hide);

  button.addEventListener("click", async () => {
    if (button.getAttribute("aria-pressed") === "true") {
      hide();
      return;
    }
    if (pending) return;

    const request = new AbortController();
    pending = request;
    button.disabled = true;
    status.textContent = "";
    try {
      const body = new FormData();
      body.set("csrfmiddlewaretoken", controls.querySelector("[name=csrfmiddlewaretoken]").value);
      const response = await fetch(controls.dataset.inlinePsk, {
        method: "POST",
        body,
        cache: "no-store",
        signal: request.signal,
      });
      if (response.redirected) throw new Error("Sign in again to reveal this key.");
      if (!response.headers.get("content-type")?.includes("application/json")) {
        throw new Error("Couldn’t reveal the key. Refresh the page and try again.");
      }
      const result = await response.json();
      if (pending !== request) return;
      if (!response.ok || typeof result.key !== "string") {
        throw new Error(result.error || "Couldn’t reveal the key.");
      }
      field.value = result.key;
      button.title = "Hide PSK";
      button.setAttribute("aria-pressed", "true");
      controls.classList.add("is-revealed");
    } catch (error) {
      if (pending === request) status.textContent = error.message;
    } finally {
      if (pending === request) {
        pending = null;
        button.disabled = false;
      }
    }
  });
}
