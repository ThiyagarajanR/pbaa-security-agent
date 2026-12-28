(() => {
  "use strict";
  const params = new URLSearchParams(window.location.search);
  document.getElementById("blocked-host").textContent = params.get("host") || "restricted host";
  document.getElementById("blocked-verdict").textContent = params.get("verdict") || "BLOCK";
  document.getElementById("blocked-reason").textContent = params.get("reason") || "matched_rule";
  document.getElementById("blocked-version").textContent = params.get("ver") || "baseline";

  document.getElementById("go-back-btn").addEventListener("click", () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.close();
    }
  });
})();
