const popup = document.createElement("div");

popup.textContent = "Hover over a link to inspect its URL";

console.log("Firefox version:", navigator.userAgent);
console.log("Public suffix API:", browser.publicSuffix);

Object.assign(popup.style, {
    position: "fixed",
    bottom: "16px",
    right: "16px",
    maxWidth: "min(520px, calc(100vw - 32px))",
    padding: "12px 16px",
    backgroundColor: "#202936",
    color: "#ffffff",
    fontSize: "14px",
    fontFamily: "Arial, sans-serif",
    borderRadius: "8px",
    boxShadow: "0 4px 12px rgba(0, 0, 0, 0.25)",
    zIndex: "2147483647",
    overflowWrap: "anywhere",
    whiteSpace: "pre-wrap",
    display: "none",
    pointerEvents: "none"
});

document.body.appendChild(popup);

let hoverRequestId = 0;

document.addEventListener("pointerover", async (event) => {
    const link = event.target.closest("a[href]");

    if (!link) {
        return;
    }

    const requestId = ++hoverRequestId;
    const url = new URL(link.href);

    // Show the popup immediately.
    popup.textContent = "Checking URL...";
    popup.style.display = "block";

    let registeredDomain = null;

    try {
        registeredDomain = await browser.runtime.sendMessage({
            type: "get-registered-domain",
            hostname: url.hostname
        });
    } catch (error) {
        console.error("Domain lookup failed:", error);
    }

    // Ignore outdated responses if the pointer has moved.
    if (requestId !== hoverRequestId) {
        return;
    }

    popup.textContent =
        "Full URL: " + url.href +
        "\nHostname: " + url.hostname +
        "\nPath: " + url.pathname +
        "\nRegistered domain: " +
        (registeredDomain ?? "Could not determine");
});

document.addEventListener("pointerout", (event) => {
    const link = event.target.closest("a[href]");

    if (!link || link.contains(event.relatedTarget)) {
        return;
    }

    hoverRequestId++;
    popup.style.display = "none";
});
