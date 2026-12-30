"use strict";

// Format a number of seconds as "1.23 s", "4.5 min" or "2.1 h".
function formatSeconds(seconds) {
  if (seconds === null || seconds === undefined) {
    return "unknown";
  }
  if (seconds < 60) {
    return seconds.toFixed(2) + " s";
  }
  if (seconds < 3600) {
    return (seconds / 60).toFixed(1) + " min";
  }
  return (seconds / 3600).toFixed(1) + " h";
}

function setText(id, text) {
  document.getElementById(id).textContent = text;
}

function render(data) {
  const summary = document.getElementById("summary");
  const details = document.getElementById("details");
  const record = data.record;
  if (!record) {
    summary.textContent = "No verification run recorded yet for " + data.bucket + ".";
    details.hidden = true;
    return;
  }
  summary.textContent = "";
  setText("bucket", record.bucket);
  const result = document.getElementById("result");
  result.textContent = record.passed ? "Passed" : "Failed";
  result.className = record.passed ? "passed" : "failed";
  setText("started", record.started_at);
  setText("rto", formatSeconds(record.rto_seconds));
  setText("rpo", formatSeconds(record.rpo_seconds));
  setText("sample", record.sample_size + " of " + record.total_objects + " objects");
  setText(
    "counts",
    [record.verified_count, record.mismatch_count, record.missing_count, record.error_count].join(" / ")
  );
  setText("run", record.run_id);
  details.hidden = false;
}

async function refresh() {
  try {
    const response = await fetch("api/latest", { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || "HTTP " + response.status);
    }
    render(data);
  } catch (err) {
    document.getElementById("details").hidden = true;
    setText("summary", "Could not load the latest run: " + err.message);
  }
}

refresh();
setInterval(refresh, 60000);
