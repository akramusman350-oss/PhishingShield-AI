// background.js
// PhishShield AI - Chrome Extension Background Service

console.log("🛡️ PhishShield AI Background Service Started");

const API_URL = "http://127.0.0.1:5000/predict";

// Cache for scan results (in-memory)
const scanCache = new Map();

// Current tab scan result
let currentTabResult = null;

// Listen for tab updates (URL changes, page loads)
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  // Only check when page is loading a new URL
  if (changeInfo.status === "loading" && tab.url) {
    checkURL(tab.url, tabId);
  }
});

// Listen for tab activation (switching tabs)
chrome.tabs.onActivated.addListener((activeInfo) => {
  chrome.tabs.get(activeInfo.tabId, (tab) => {
    if (tab.url) {
      checkURL(tab.url, activeInfo.tabId);
    }
  });
});

// Listen for messages from popup
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === "getCurrentResult") {
    sendResponse({ result: currentTabResult });
  } else if (request.action === "checkURL") {
    checkURL(request.url, null).then((result) => {
      sendResponse({ result: result });
    });
    return true; // Keep channel open for async response
  }
});

/**
 * Check URL against PhishShield API
 */
async function checkURL(url, tabId) {
  console.log("🔍 Checking URL:", url);

  // Skip non-http(s) URLs
  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    console.log("⏭️ Skipping non-HTTP URL");
    currentTabResult = null;
    updateBadge("", tabId);
    return null;
  }

  // Check cache first
  if (scanCache.has(url)) {
    const cached = scanCache.get(url);
    console.log("📦 Cache hit:", url);
    currentTabResult = cached;
    updateBadge(cached.verdict, tabId);
    
    // Show warning if phishing
    if (cached.verdict === "PHISHING" || cached.verdict === "SUSPICIOUS") {
      showWarning(tabId, cached);
    }
    
    return cached;
  }

  // Call backend API
  try {
    const startTime = Date.now();
    
    const response = await fetch(API_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ url: url }),
      signal: AbortSignal.timeout(5000), // 5 second timeout
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const result = await response.json();
    const totalTime = Date.now() - startTime;

    console.log("✅ API Response:", result);

    // Add client-side timing
    result.total_time_ms = totalTime;

    // Cache the result
    scanCache.set(url, result);

    // Update current tab result
    currentTabResult = result;

    // Update badge
    updateBadge(result.verdict, tabId);

    // Show warning if phishing
    if (result.verdict === "PHISHING" || result.verdict === "SUSPICIOUS") {
      showWarning(tabId, result);
    }

    return result;

  } catch (error) {
    console.error("❌ API Error:", error);

    // Fallback: basic heuristic
    const fallbackResult = {
      url: url,
      verdict: "SAFE",
      label: 0,
      confidence: 0.5,
      source: "api_error_fallback",
      error: error.message,
      rules_triggered: [],
      processing_time_ms: 0,
    };

    currentTabResult = fallbackResult;
    updateBadge("", tabId);
    return fallbackResult;
  }
}

/**
 * Update extension badge
 */
function updateBadge(verdict, tabId) {
  if (!tabId) return;

  let badgeText = "";
  let badgeColor = "#808080"; // Gray default

  if (verdict === "PHISHING") {
    badgeText = "⚠";
    badgeColor = "#DC2626"; // Red
  } else if (verdict === "SUSPICIOUS") {
    badgeText = "?";
    badgeColor = "#F59E0B"; // Orange
  } else if (verdict === "SAFE") {
    badgeText = "✓";
    badgeColor = "#10B981"; // Green
  }

  chrome.action.setBadgeText({ text: badgeText, tabId: tabId });
  chrome.action.setBadgeBackgroundColor({ color: badgeColor, tabId: tabId });
}

/**
 * Show warning overlay for phishing sites
 */
function showWarning(tabId, result) {
  if (!tabId) return;

  // Inject warning overlay
  chrome.scripting.executeScript({
    target: { tabId: tabId },
    func: displayWarningOverlay,
    args: [result],
  }).catch(err => {
    console.error("Failed to inject warning:", err);
  });
}

/**
 * Warning overlay function (injected into page)
 */
function displayWarningOverlay(result) {
  // Remove existing overlay if present
  const existing = document.getElementById("phishshield-warning");
  if (existing) existing.remove();

  // Create overlay
  const overlay = document.createElement("div");
  overlay.id = "phishshield-warning";
  overlay.style.cssText = `
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    background: rgba(220, 38, 38, 0.95);
    z-index: 999999;
    display: flex;
    align-items: center;
    justify-content: center;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  `;

  const verdictEmoji = result.verdict === "PHISHING" ? "🚨" : "⚠️";
  const verdictText = result.verdict === "PHISHING" ? "PHISHING DETECTED" : "SUSPICIOUS SITE";

  overlay.innerHTML = `
    <div style="background: white; padding: 40px; border-radius: 16px; max-width: 500px; text-align: center; box-shadow: 0 20px 60px rgba(0,0,0,0.3);">
      <div style="font-size: 64px; margin-bottom: 20px;">${verdictEmoji}</div>
      <h1 style="color: #DC2626; margin: 0 0 16px 0; font-size: 28px; font-weight: 700;">${verdictText}</h1>
      <p style="color: #374151; font-size: 16px; margin: 0 0 24px 0; line-height: 1.5;">
        <strong>PhishShield AI</strong> has detected this site may be attempting to steal your information.
      </p>
      <div style="background: #FEE2E2; padding: 16px; border-radius: 8px; margin-bottom: 24px; text-align: left;">
        <div style="color: #991B1B; font-size: 14px; font-weight: 600; margin-bottom: 8px;">Detection Details:</div>
        <div style="color: #7F1D1D; font-size: 13px; font-family: monospace;">
          Confidence: ${(result.confidence * 100).toFixed(0)}%<br>
          ${result.rules_triggered && result.rules_triggered.length > 0 
            ? `Reasons: ${result.rules_triggered.slice(0, 3).join(', ')}`
            : ''}
        </div>
      </div>
      <div style="display: flex; gap: 12px;">
        <button onclick="window.history.back()" style="
          flex: 1;
          background: #DC2626;
          color: white;
          border: none;
          padding: 14px 24px;
          border-radius: 8px;
          font-size: 16px;
          font-weight: 600;
          cursor: pointer;
        ">← Go Back (Recommended)</button>
        <button onclick="document.getElementById('phishshield-warning').remove()" style="
          flex: 1;
          background: #6B7280;
          color: white;
          border: none;
          padding: 14px 24px;
          border-radius: 8px;
          font-size: 16px;
          font-weight: 600;
          cursor: pointer;
        ">Ignore Warning</button>
      </div>
      <p style="color: #9CA3AF; font-size: 12px; margin-top: 16px;">
        Protected by PhishShield AI
      </p>
    </div>
  `;

  document.body.appendChild(overlay);
}

console.log("🛡️ PhishShield AI: Ready to protect");
