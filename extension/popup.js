// popup.js
// PhishShield AI - Extension Popup

console.log("🛡️ PhishShield AI Popup Loaded");

// Get current tab and display result
chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  const currentTab = tabs[0];
  
  if (!currentTab || !currentTab.url) {
    showError("No active tab");
    return;
  }

  // Display current URL
  document.getElementById("current-url").textContent = currentTab.url;

  // Get scan result from background
  chrome.runtime.sendMessage(
    { action: "getCurrentResult" },
    (response) => {
      if (response && response.result) {
        displayResult(response.result);
      } else {
        // Request fresh scan
        chrome.runtime.sendMessage(
          { action: "checkURL", url: currentTab.url },
          (response) => {
            if (response && response.result) {
              displayResult(response.result);
            } else {
              showError("Failed to scan URL");
            }
          }
        );
      }
    }
  );
});

/**
 * Display scan result in popup
 */
function displayResult(result) {
  console.log("Displaying result:", result);

  const statusIcon = document.getElementById("status-icon");
  const statusText = document.getElementById("status-text");
  const confidenceValue = document.getElementById("confidence-value");
  const sourceValue = document.getElementById("source-value");
  const responseTime = document.getElementById("response-time");
  const detailsSection = document.getElementById("details-section");

  // Update status
  if (result.verdict === "PHISHING") {
    statusIcon.textContent = "🚨";
    statusText.textContent = "PHISHING DETECTED";
    statusText.style.color = "#DC2626";
    document.body.style.background = "linear-gradient(135deg, #FEE2E2 0%, #FECACA 100%)";
  } else if (result.verdict === "SUSPICIOUS") {
    statusIcon.textContent = "⚠️";
    statusText.textContent = "SUSPICIOUS";
    statusText.style.color = "#F59E0B";
    document.body.style.background = "linear-gradient(135deg, #FEF3C7 0%, #FDE68A 100%)";
  } else {
    statusIcon.textContent = "✅";
    statusText.textContent = "SAFE";
    statusText.style.color = "#10B981";
    document.body.style.background = "linear-gradient(135deg, #D1FAE5 0%, #A7F3D0 100%)";
  }

  // Update confidence
  const confidencePercent = (result.confidence * 100).toFixed(1);
  confidenceValue.textContent = `${confidencePercent}%`;

  // Update source
  sourceValue.textContent = result.source || result.layer || "Unknown";

  // Update response time
  const timeMs = result.total_time_ms || result.processing_time_ms || 0;
  responseTime.textContent = `${timeMs.toFixed(0)}ms`;

  // Show details if phishing/suspicious
  if (result.rules_triggered && result.rules_triggered.length > 0) {
    detailsSection.style.display = "block";
    const rulesList = document.getElementById("rules-list");
    rulesList.innerHTML = "";

    result.rules_triggered.forEach((rule) => {
      const li = document.createElement("li");
      li.textContent = rule;
      li.style.cssText = `
        padding: 8px 12px;
        background: rgba(220, 38, 38, 0.1);
        border-radius: 6px;
        margin-bottom: 8px;
        font-size: 13px;
        color: #991B1B;
        font-family: monospace;
      `;
      rulesList.appendChild(li);
    });
  } else {
    detailsSection.style.display = "none";
  }

  // Update heuristic score if available
  if (result.heuristic_score !== undefined) {
    const heuristicPercent = (result.heuristic_score * 100).toFixed(0);
    document.getElementById("heuristic-score").textContent = `${heuristicPercent}%`;
  }
}

/**
 * Show error message
 */
function showError(message) {
  document.getElementById("status-icon").textContent = "❌";
  document.getElementById("status-text").textContent = "ERROR";
  document.getElementById("confidence-value").textContent = message;
}
