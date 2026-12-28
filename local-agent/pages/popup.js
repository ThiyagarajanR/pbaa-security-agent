(() => {
  "use strict";

  const statusMsg = document.getElementById("status-msg");

  async function refresh() {
    const res = await chrome.runtime.sendMessage({ type: "PBAA_GET_STATUS" });
    if (!res?.ok) {
      statusMsg.textContent = "Unable to read agent status.";
      return;
    }
    document.getElementById("rules-ver").textContent = res.rulesVersion;
    document.getElementById("blocked-domains").textContent = String(res.blockedDomains);
    document.getElementById("blocked-hashes").textContent = String(res.blockedHashes);
    document.getElementById("ring-count").textContent = `${res.ringBufferCount} / 300`;
    document.getElementById("fail-open").textContent = String(res.failOpenCount);
  }

  document.getElementById("sync-btn").addEventListener("click", async () => {
    statusMsg.textContent = "Syncing with cloud…";
    const res = await chrome.runtime.sendMessage({ type: "PBAA_SYNC_NOW" });
    statusMsg.textContent = res?.ok
      ? `Synced (server version ${res.serverRulesVersion}).`
      : `Fail-open active (${res?.error || res?.skipped || "offline"}).`;
    await refresh();
  });

  document.getElementById("rollback-btn").addEventListener("click", async () => {
    const res = await chrome.runtime.sendMessage({ type: "PBAA_ROLLBACK" });
    statusMsg.textContent = res?.rolledBack
      ? `Rolled back to ${res.rulesVersion}.`
      : "No previous rule snapshot available.";
    await refresh();
  });

  void refresh();
})();
