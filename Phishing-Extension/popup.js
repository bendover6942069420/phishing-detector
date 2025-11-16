document.addEventListener('DOMContentLoaded', () => {
  // Find the current active tab
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs[0] || !tabs[0].id) return; // Error handling

    const currentTabId = tabs[0].id;
    const currentUrl = tabs[0].url;
    
    // Update the popup with the URL
    document.getElementById('url').textContent = currentUrl;

    // Get the stored score from background.js
    chrome.storage.local.get([currentTabId.toString()], (result) => {
      const data = result[currentTabId.toString()];

      if (data) {
        // We have a score! Display it
        const score = data.phishing_score;
        const percentage = (score * 100).toFixed(0);

        const scoreEl = document.getElementById('score');
        const messageEl = document.getElementById('message');

        scoreEl.textContent = `${percentage}%`;

        if (score > 0.85) {
          scoreEl.style.color = 'red';
          messageEl.textContent = 'DANGEROUS';
        } else if (score > 0.5) {
          scoreEl.style.color = 'orange';
          messageEl.textContent = 'Suspicious';
        } else {
          scoreEl.style.color = 'green';
          messageEl.textContent = 'Looks Safe';
        }
      } else {
        // No score found yet
        document.getElementById('message').textContent = 'No score available. Try reloading.';
      }
    });
  });
});