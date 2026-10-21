browser.runtime.onMessage.addListener(async (message) => {
    if (message.type !== "get-registered-domain") {
        return;
    }

    try {
        console.log("Looking up hostname:", message.hostname);

        const result = browser.publicSuffix.getDomain(
            message.hostname
        );

        console.log("Registered domain result:", result);

        return result;
    } catch (error) {
        console.error("Domain lookup error:", error);
        throw error;
    }
});
