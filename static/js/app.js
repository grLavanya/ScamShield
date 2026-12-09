/* ScamShield frontend controller using safe DOM manipulation APIs only */
(function initScamShield() {
  "use strict";

  // Cache references to interactive DOM elements
  const formEl = document.getElementById("analyze-form");
  const channelEl = document.getElementById("channel-select");
  const senderEl = document.getElementById("sender-input");
  const messageEl = document.getElementById("message-input");
  const analyzeBtn = document.getElementById("analyze-btn");
  const clearBtn = document.getElementById("clear-btn");
  const errorBanner = document.getElementById("error-banner");
  const presetGrid = document.getElementById("preset-buttons");
  const emptyState = document.getElementById("empty-state");
  const resultsPanel = document.getElementById("results-panel");
  const verdictPill = document.getElementById("verdict-pill");
  const scoreReadout = document.getElementById("score-readout");
  const gaugeFill = document.getElementById("gauge-fill");
  const summaryText = document.getElementById("summary-text");
  const confidenceNote = document.getElementById("confidence-note");
  const signalsList = document.getElementById("signals-list");
  const urlsList = document.getElementById("urls-list");
  const contactsSummary = document.getElementById("contacts-summary");
  const adviceList = document.getElementById("advice-list");
  const statsBar = document.getElementById("stats-bar");
  const historyList = document.getElementById("history-list");

  // Remove all child nodes safely without touching HTML strings
  function clearChildren(container) {
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }
  }

  // Show or hide inline error feedback
  function showError(message) {
    if (!message) {
      errorBanner.textContent = "";
      errorBanner.classList.add("hidden");
      return;
    }
    errorBanner.textContent = message;
    errorBanner.classList.remove("hidden");
  }

  // Append a single text list item to a UL/OL element
  function appendListItem(listEl, primaryText, secondaryText) {
    const li = document.createElement("li");
    const strong = document.createElement("strong");
    strong.textContent = primaryText;
    li.appendChild(strong);
    if (secondaryText) {
      const span = document.createElement("span");
      span.textContent = " — " + secondaryText;
      li.appendChild(span);
    }
    listEl.appendChild(li);
  }

  // Style the risk gauge bar and verdict pill based on verdict band
  function updateGauge(score, verdict) {
    // Reset score bar and apply verdict-specific color class
    scoreReadout.textContent = String(score) + " / 100";
    verdictPill.textContent = verdict;
    verdictPill.className = "verdict-pill";
    gaugeFill.style.width = String(score) + "%";

    // High Risk uses red, Caution uses amber, Safe uses green
    if (verdict === "High Risk") {
      verdictPill.classList.add("verdict-danger");
      gaugeFill.style.backgroundColor = "#dc2626";
    } else if (verdict === "Caution") {
      verdictPill.classList.add("verdict-caution");
      gaugeFill.style.backgroundColor = "#d97706";
    } else {
      verdictPill.classList.add("verdict-safe");
      gaugeFill.style.backgroundColor = "#16a34a";
    }
  }

  // Render full analysis response into the right-hand results panel
  function renderAnalysis(data) {
    // Reveal results panel and populate top-level score summary
    emptyState.classList.add("hidden");
    resultsPanel.classList.remove("hidden");
    updateGauge(data.risk_score, data.verdict);
    summaryText.textContent = data.summary;
    confidenceNote.textContent = data.confidence_note;

    // Populate detected scam signals
    clearChildren(signalsList);
    if (data.signals.length === 0) {
      appendListItem(signalsList, "No scam rules triggered", "");
    } else {
      data.signals.forEach(function renderSignal(sig) {
        const heading = sig.label + " (+" + String(sig.weight) + ")";
        const detail = sig.explanation + " [Matched: \"" + sig.matched_text + "\"]";
        appendListItem(signalsList, heading, detail);
      });
    }

    // Populate inspected URLs and lookalike findings
    clearChildren(urlsList);
    if (data.url_findings.length === 0) {
      appendListItem(urlsList, "No links found in message", "");
    } else {
      data.url_findings.forEach(function renderUrl(item) {
        const flagsLabel = item.flags.length > 0
          ? item.flags.join(", ")
          : "no risky flags";
        const brandNote = item.lookalike_target
          ? " | Mimics: " + item.lookalike_target
          : "";
        appendListItem(
          urlsList,
          item.host + " (+" + String(item.risk_points) + ")",
          flagsLabel + brandNote
        );
      });
    }

    // Summarize extracted phone numbers and emails
    const phoneText = data.extracted_phones.length > 0
      ? "Phones: " + data.extracted_phones.join(", ")
      : "Phones: none";
    const emailText = data.extracted_emails.length > 0
      ? "Emails: " + data.extracted_emails.join(", ")
      : "Emails: none";
    contactsSummary.textContent = phoneText + " | " + emailText;

    // Render tailored safety advice bullets
    clearChildren(adviceList);
    data.advice.forEach(function renderTip(tip) {
      const li = document.createElement("li");
      li.textContent = tip;
      adviceList.appendChild(li);
    });
  }

  // Render aggregate counters and recent redacted history entries
  function renderHistory(summary) {
    // Render clickable chip for each verdict counter
    clearChildren(statsBar);
    const chips = [
      "Total: " + String(summary.total_checked),
      "High Risk: " + String(summary.high_risk_count),
      "Caution: " + String(summary.caution_count),
      "Safe: " + String(summary.safe_count)
    ];
    chips.forEach(function addChip(label) {
      const span = document.createElement("span");
      span.className = "stat-chip";
      span.textContent = label;
      statsBar.appendChild(span);
    });

    // List recent digit-redacted checks below the stats bar
    clearChildren(historyList);
    if (summary.recent_entries.length === 0) {
      appendListItem(historyList, "No messages inspected yet", "");
      return;
    }
    summary.recent_entries.forEach(function addEntry(entry) {
      const title = "[" + entry.verdict + " " + String(entry.risk_score) + "] " +
        entry.channel.toUpperCase();
      appendListItem(historyList, title, entry.preview);
    });
  }

  // Fetch redacted history summary from backend
  async function refreshHistory() {
    // Ignore non-OK responses silently on background refresh
    try {
      const response = await fetch("/api/history");
      if (!response.ok) {
        return;
      }
      const data = await response.json();
      renderHistory(data);
    } catch (_err) {
      showError("Unable to refresh recent scan history.");
    }
  }

  // Load curated Indian scam presets and bind click handlers
  async function loadPresets() {
    try {
      const response = await fetch("/api/samples");
      if (!response.ok) {
        return;
      }
      const samples = await response.json();
      // Build one pill button per curated sample preset
      clearChildren(presetGrid);
      samples.forEach(function addPresetButton(sample) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "preset-btn";
        btn.textContent = sample.title;
        btn.addEventListener("click", function fillPreset() {
          channelEl.value = sample.channel;
          senderEl.value = sample.sender_hint || "";
          messageEl.value = sample.message;
          // Disable submit button while waiting for API response
    showError("");
        });
        presetGrid.appendChild(btn);
      });
    } catch (_err) {
      showError("Unable to load demo presets.");
    }
  }

  // Submit message payload to POST /api/analyze
  formEl.addEventListener("submit", async function onAnalyzeSubmit(event) {
    // Validate minimum visible message length before network call
    event.preventDefault();
    const trimmed = messageEl.value.trim();
    if (trimmed.length < 5) {
      showError("Please enter at least 5 characters to analyze.");
      return;
    }

    // Disable submit button while waiting for API response
    showError("");
    analyzeBtn.disabled = true;
    analyzeBtn.textContent = "Analyzing...";

    try {
      // Post JSON payload to the same-origin FastAPI endpoint
      const payload = {
        message: trimmed,
        channel: channelEl.value,
        sender_hint: senderEl.value.trim() || null
      };
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const body = await response.json();
      if (!response.ok) {
        showError(body.detail || "Analysis failed. Please check your input.");
        return;
      }
      renderAnalysis(body);
      await refreshHistory();
    } catch (_err) {
      showError("Network error while contacting ScamShield API.");
    } finally {
      // Always re-enable the submit button after completion
      analyzeBtn.disabled = false;
      analyzeBtn.textContent = "Analyze Message";
    }
  });

  // Reset form and hide previous results
  clearBtn.addEventListener("click", function onClearClick() {
    formEl.reset();
    // Disable submit button while waiting for API response
    showError("");
    resultsPanel.classList.add("hidden");
    emptyState.classList.remove("hidden");
  });

  // Initialize presets and history on page load
  loadPresets();
  refreshHistory();
})();
