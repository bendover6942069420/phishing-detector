// This function checks the URL against our Python API
async function checkUrl(url) {
  try {
    const response = await fetch('http://127.0.0.1:5000/check-url', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ url: url }),
    });

    if (!response.ok) {
      throw new Error(`HTTP error! status: ${response.status}`);
    }

    const data = await response.json();
    return data; // Returns { url: "...", phishing_score: 0.9 }

  } catch (error) {
    console.error("Error checking URL:", error);
    // Return a default "safe" score if API fails so we don't block everything
    return { url: url, phishing_score: 0.0 }; 
  }
}

// --- Main Event Listener ---
// Fires every time a user navigates to a new page
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  // Check if the tab update is complete and it's a new, valid URL
  if (changeInfo.status === 'complete' && tab.url && tab.active) {
    chrome.storage.local.remove(tabId.toString()); // Force-clears the old, stuck score
    // Don't check internal chrome pages or our own API
    if (tab.url.startsWith('chrome://') || tab.url.includes('127.0.0.1')) {
      return;
    }
    const urlObj = new URL(tab.url);
    let cleanUrl = urlObj.origin + '/'; // This just gets 'https://github.com/'

    if (urlObj.hostname.startsWith('www.')) {
      cleanUrl = urlObj.protocol + '//' + urlObj.hostname.substring(4) + '/';
}
    console.log(`Checking URL: ${cleanUrl}`);
    const result = await checkUrl(cleanUrl);
    console.log("Got result:", result);

    // Store the result for the popup to use
    chrome.storage.local.set({ [tabId]: result });

    // --- WARNING LOGIC ---
    // If the score is dangerously high (e.g., > 85%)
    if (result.phishing_score > 0.85) {
      
      // Create a prominent notification
      chrome.notifications.create({
        type: 'basic',
        iconUrl: 'icon.png',
        title: 'Phishing Warning!',
        message: `This site has a ${ (result.phishing_score * 100).toFixed(0) }% chance of being malicious.`,
        priority: 2
      });

      // You could also redirect the user to a "blocked.html" page
      // chrome.tabs.update(tabId, { url: 'blocked.html' });
    }
  }
});