const retrieveForm = document.querySelector("#retrieve-key");

if (retrieveForm) {
  const token = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  if (token && token.length <= 512) {
    retrieveForm.elements.token.value = token;
    retrieveForm.querySelector("button").disabled = false;
  } else {
    document.querySelector("#retrieve-info").textContent = "Open the link from your Wi-Fi email.";
  }
}
