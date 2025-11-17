// --- API Key Check Function (No changes) ---
async function checkUrl(url) {
  const MY_API_KEY = 'my-local-secret-key'; // Your secret key

  try {
    const response = await fetch('http://127.0.0.1:5000/check-url', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': MY_API_KEY
      },
      body: JSON.stringify({ url: url }),
    });

    if (!response.ok) {
      throw new Error(`HTTP error! status: ${response.status}`);
    }
    const data = await response.json();
    return data;
  } catch (error) {
    console.error("Error checking URL:", error);
    return { url: url, phishing_score: 0.0 }; 
  }
}

// --- NEW LISTENER: Clears score *before* page loads ---
// This fires instantly, before the 'onUpdated' listener
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  // Check if this is the main frame (not an iframe)
  if (details.frameId === 0) {
    // This clears the "ghost" 74% score
    chrome.storage.local.remove(details.tabId.toString());
    console.log("onBeforeNavigate: Cleared score for tab:", details.tabId);
  }
});


// --- UPDATED LISTENER: Sets score *after* page loads ---
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {

  // Only run when the page is COMPLETE
  if (changeInfo.status === 'complete' && tab.url && tab.active) {
    
    // Don't check internal chrome pages or our own API
    if (tab.url.startsWith('chrome://') || tab.url.includes('127.0.0.1')) {
      return;
    }

    // --- Start of URL Cleaning ---
    const urlObj = new URL(tab.url);
    let cleanUrl = urlObj.origin + '/'; // Check only the origin

    if (urlObj.hostname.startsWith('www.')) {
      cleanUrl = urlObj.protocol + '//' + urlObj.hostname.substring(4) + '/';
    }
    // --- End of URL Cleaning ---

    console.log(`Checking cleaned URL: ${cleanUrl}`);
    const result = await checkUrl(cleanUrl);
    console.log("Got result:", result);

    // Store the new, correct result
    chrome.storage.local.set({ [tabId]: result });

    // --- WARNING LOGIC ---
    if (result.phishing_score > 0.85) {
      chrome.notifications.create({
        type: 'basic',
        iconUrl: 'icon.png',
        title: 'Phishing Warning!',
        message: `This site has a ${(result.phishing_score * 100).toFixed(0)}% chance of being malicious.`,
        priority: 2
      });
    }
  }
});