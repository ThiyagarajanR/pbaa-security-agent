(() => {
  "use strict";

  const statusMsg = document.getElementById("status-msg");
  const syncBtn = document.getElementById("sync-btn");
  const rollbackBtn = document.getElementById("rollback-btn");

  function setBusy(busy) {
    syncBtn.disabled = busy;
    rollbackBtn.disabled = busy;
  }

  function friendlySyncNote(res) {
    if (res?.skipped === "backoff") return "waiting before retrying";
    if (res?.skipped === "in_flight") return "update already running";
    if (res?.skipped === "disabled") return "sync is turned off";
    if (res?.error === "HTTP 429") return "too many requests — try again soon";
    if (res?.error === "HTTP 422") return "skipped an unreadable item";
    if (res?.error) return res.error;
    return "offline";
  }

  async function refresh() {
    try {
      const res = await chrome.runtime.sendMessage({ type: "PBAA_GET_STATUS" });
      if (!res?.ok) {
        statusMsg.textContent = "Couldn't read shield status. Please try again.";
        return;
      }
      document.getElementById("rules-ver").textContent = res.rulesVersion;
      document.getElementById("blocked-domains").textContent = String(res.blockedDomains);
      document.getElementById("blocked-hashes").textContent = String(res.blockedHashes);
      document.getElementById("ring-count").textContent = `${res.ringBufferCount} / 300`;
      document.getElementById("fail-open").textContent = String(res.failOpenCount);
    } catch {
      statusMsg.textContent = "Couldn't reach the extension right now.";
    }
  }

  syncBtn.addEventListener("click", async () => {
    setBusy(true);
    statusMsg.textContent = "Checking for rule updates…";
    try {
      const res = await chrome.runtime.sendMessage({ type: "PBAA_SYNC_NOW" });
      statusMsg.textContent = res?.ok
        ? `Updated (saved rules ${res.serverRulesVersion}).`
        : `Local protection is still on (${friendlySyncNote(res)}).`;
    } catch {
      statusMsg.textContent = "Local protection is still on (unable to reach cloud).";
    } finally {
      await refresh();
      setBusy(false);
    }
  });

  rollbackBtn.addEventListener("click", async () => {
    setBusy(true);
    statusMsg.textContent = "Restoring earlier rules…";
    try {
      const res = await chrome.runtime.sendMessage({ type: "PBAA_ROLLBACK" });
      statusMsg.textContent = res?.rolledBack
        ? `Restored saved rules ${res.rulesVersion}.`
        : "No earlier saved rules to restore.";
    } catch {
      statusMsg.textContent = "Couldn't undo the last change right now.";
    } finally {
      await refresh();
      setBusy(false);
    }
  });

  void refresh();
})();
