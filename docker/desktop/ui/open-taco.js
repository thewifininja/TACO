const openTaco = document.getElementById("open-taco");

openTaco.addEventListener("click", (event) => {
    const client = window.ddClient;
    if (client?.host?.openExternal) {
        event.preventDefault();
        client.host.openExternal(openTaco.href);
    } else if (client?.openExternal) {
        event.preventDefault();
        client.openExternal(openTaco.href);
    }
});
