// Read a Protocol Buffers variable-length integer (varint).
function readVarint(bytes, offset) {
    let value = 0;
    let multiplier = 1;

    while (offset < bytes.length) {
        const byte = bytes[offset++];

        // Each byte contributes seven bits to the integer.
        value += (byte & 0x7F) * multiplier;

        // The highest bit indicates whether another byte follows.
        if ((byte & 0x80) === 0) {
            return { value, offset };
        }

        multiplier *= 128;

        // Prevent unsafe integer calculations.
        if (multiplier > Number.MAX_SAFE_INTEGER) {
            throw new Error("Protocol Buffers integer is too large.");
        }
    }

    throw new Error("Unexpected end of varint.");
}


// Skip a field we don't need to interpret.
function skipField(bytes, offset, wireType) {
    switch (wireType) {
        case 0: // Varint
            return readVarint(bytes, offset).offset;

        case 1: // 64-bit value
            return offset + 8;

        case 2: { // Length-delimited field
            const length = readVarint(bytes, offset);
            return length.offset + length.value;
        }

        case 5: // 32-bit value
            return offset + 4;

        default:
            throw new Error("Unsupported Protocol Buffers wire type.");
    }
}


// Decode Google's Duration message.
function decodeDuration(bytes) {
    let offset = 0;
    const duration = { seconds: 0, nanos: 0 };

    while (offset < bytes.length) {
        const tag = readVarint(bytes, offset);
        offset = tag.offset;

        const field = Math.floor(tag.value / 8);
        const wireType = tag.value % 8;

        // Field 1 contains the number of seconds.
        if (field === 1 && wireType === 0) {
            const result = readVarint(bytes, offset);
            duration.seconds = result.value;
            offset = result.offset;

        // Field 2 contains the fractional nanoseconds.
        } else if (field === 2 && wireType === 0) {
            const result = readVarint(bytes, offset);
            duration.nanos = result.value;
            offset = result.offset;

        } else {
            offset = skipField(bytes, offset, wireType);
        }
    }

    return duration;
}


// Decode an individual ThreatUrl message.
function decodeThreatUrl(bytes) {
    let offset = 0;

    const threat = {
        url: "",
        threatTypes: []
    };

    // Convert Google's numeric threat types into readable names.
    const threatTypeNames = {
        1: "MALWARE",
        2: "SOCIAL_ENGINEERING",
        3: "UNWANTED_SOFTWARE",
        4: "POTENTIALLY_HARMFUL_APPLICATION"
    };

    while (offset < bytes.length) {
        const tag = readVarint(bytes, offset);
        offset = tag.offset;

        const field = Math.floor(tag.value / 8);
        const wireType = tag.value % 8;

        // Field 1 contains the matched URL.
        if (field === 1 && wireType === 2) {
            const length = readVarint(bytes, offset);
            offset = length.offset;

            const end = offset + length.value;

            if (end > bytes.length) {
                throw new Error("Invalid threat URL field.");
            }

            threat.url = new TextDecoder().decode(
                bytes.subarray(offset, end)
            );

            offset = end;

        // Field 2 contains the threat types.
        } else if (field === 2 && wireType === 0) {
            // Handle an individual enum value.
            const result = readVarint(bytes, offset);
            offset = result.offset;

            threat.threatTypes.push(
                threatTypeNames[result.value] ??
                `UNKNOWN_THREAT_TYPE_${result.value}`
            );

        } else if (field === 2 && wireType === 2) {
            // Handle packed repeated enum values.
            const length = readVarint(bytes, offset);
            offset = length.offset;

            const end = offset + length.value;

            if (end > bytes.length) {
                throw new Error("Invalid packed threat types.");
            }

            while (offset < end) {
                const result = readVarint(bytes, offset);
                offset = result.offset;

                threat.threatTypes.push(
                    threatTypeNames[result.value] ??
                    `UNKNOWN_THREAT_TYPE_${result.value}`
                );
            }

        } else {
            // Ignore fields we don't need.
            offset = skipField(bytes, offset, wireType);
        }
    }

    return threat;
}


// Decode the complete Google Safe Browsing response.
function decodeSafeBrowsingResponse(bytes) {
    let offset = 0;

    const result = {
        threats: [],
        cacheDuration: null
    };

    while (offset < bytes.length) {
        const tag = readVarint(bytes, offset);
        offset = tag.offset;

        const field = Math.floor(tag.value / 8);
        const wireType = tag.value % 8;

        // Field 1 contains repeated ThreatUrl messages.
        if (field === 1 && wireType === 2) {
            const length = readVarint(bytes, offset);
            offset = length.offset;

            const end = offset + length.value;

            if (end > bytes.length) {
                throw new Error("Invalid threat message.");
            }

            const threatBytes = bytes.subarray(offset, end);

            result.threats.push(
                decodeThreatUrl(threatBytes)
            );

            offset = end;

        // Field 2 contains the cache duration.
        } else if (field === 2 && wireType === 2) {
            const length = readVarint(bytes, offset);
            offset = length.offset;

            const end = offset + length.value;

            if (end > bytes.length) {
                throw new Error("Invalid cache duration.");
            }

            result.cacheDuration = decodeDuration(
                bytes.subarray(offset, end)
            );

            offset = end;

        } else {
            // Ignore any unrecognized fields.
            offset = skipField(bytes, offset, wireType);
        }
    }

    return result;
}


// Handle requests from content.js.
browser.runtime.onMessage.addListener(async (message) => {

    // Define the Protocol Buffers structure used by Safe Browsing v5.
    const safeBrowsingSchema = `
        syntax = "proto3";

        package safe;

        // Represents Google's cache duration.
        message Duration {
            int64 seconds = 1;
            int32 nanos = 2;
        }

        // Google's possible threat classifications.
        enum ThreatType {
            THREAT_TYPE_UNSPECIFIED = 0;
            MALWARE = 1;
            SOCIAL_ENGINEERING = 2;
            UNWANTED_SOFTWARE = 3;
            POTENTIALLY_HARMFUL_APPLICATION = 4;
        }

        // Represents an individual URL identified as a threat.
        message ThreatUrl {
            string url = 1;
            repeated ThreatType threat_types = 2;
        }

        // Represents the complete response from Google's URL Search API.
        message SearchUrlsResponse {
            repeated ThreatUrl threats = 1;
            Duration cache_duration = 2;
        }
    `;

    // Handle registered-domain lookups.
    if (message.type === "get-registered-domain") {
        try {
            console.log("Looking up hostname:", message.hostname);

            // Use Firefox's Public Suffix API to find the registered domain.
            const result = browser.publicSuffix.getDomain(message.hostname);

            console.log("Registered domain result:", result);
            return result;

        } catch (error) {
            console.error("Domain lookup error:", error);
            throw error;
        }
    }

    // Handle Google Safe Browsing URL checks.
    if (message.type === "check-safe-browsing") {

        // Confirm that the Safe Browsing message reached the background script.
        console.log("Received Safe Browsing request:", message.url);

        const API_KEY = "AIzaSyCBeRNTrGJ5-j9N1QgDoPJGLcZke0HXfag";

        // Build the GET request URL and encode its query parameters.
        const endpoint = new URL(
            "https://safebrowsing.googleapis.com/v5/urls:search"
        );

        endpoint.searchParams.set("key", API_KEY);

        // Add the URL we want Google to check.
        endpoint.searchParams.append("urls", message.url);

        try {
            
            // Send the URL to Google's Safe Browsing service.
            const response = await fetch(endpoint, {
                method: "GET"
            });

            // Check for unsuccessful HTTP responses.
            if (!response.ok) {
                const errorDetails = await response.text();

                console.error("Google API error:", errorDetails);

                throw new Error(
                    `HTTP ${response.status}: ${errorDetails}`
                );
            }

            // Read Google's response as binary data.
            const responseBuffer = await response.arrayBuffer();

            // Convert the binary response into a byte array.
            const responseBytes = new Uint8Array(responseBuffer);

            // Decode the response using our custom decoder.
            const result = decodeSafeBrowsingResponse(responseBytes);

            // Extract the threats returned by Google.
            const threats = result.threats;

            // Display the decoded response in the background console.
            console.log("Decoded Safe Browsing results:", result);

            // Send the results back to content.js.
            return {
                isThreat: threats.length > 0,
                threats: threats,
                cacheDuration: result.cacheDuration
            };

        } catch (error) {
            console.error("Safe Browsing request failed:", error);

            // Let content.js distinguish an API failure from a clean result.
            return {
                error: error.message
            };
        }
    }
});
