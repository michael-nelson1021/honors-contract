# honors-contract
Firefox web extension for CSCE 3550 Fall 2026 honors contract. Uses the Google Safe Browsing API and Firefox Public Suffix API to display the full URL, hostname, path, registered domain, and Google Safe Browsing results whenever you hover over a link.

Note: This version of this extension has only a placeholder API key for security reasons. In order for it to function, the placeholder must be replaced with your own Google Safe Browsing API key. To do this, go to the Google Cloud Console, create a project, go to APIs & Services, then Credentials, then click Create Credentials. Once you have the key, go to line 203 in background.js and replace the API_KEY in the quotes with your API key.

Set Up Instructions:
1. In Firefox, open a new tab and type "about:debugging" in the search bar without the quotes, then hit enter.
2. Go to "This Firefox," then click "Load Temporary Add-on..."
3. Finally, select any file in the honors-contract folder.

Whenever you want to remove the extension, just click "Remove" under the "honors-contract" extension.
Alternatively, the extension will be automatically removed whenever the browser windows is closed.
