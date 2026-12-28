/**
 * Normalization, SHA-256 domainHash, and Safe Browsing 4-byte prefix helpers.
 * Works identically in Chrome MV3 service workers and Node.js (tests).
 */

export function normalizeHost(rawUrlOrHost) {
  if (!rawUrlOrHost || typeof rawUrlOrHost !== "string") return "";
  let host = rawUrlOrHost.trim().toLowerCase();
  try {
    if (host.includes("://")) {
      host = new URL(host).hostname.toLowerCase();
    } else {
      host = host.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0];
      if (host.includes(":")) host = host.split(":", 1)[0];
    }
  } catch {
    host = host.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0];
  }
  return host.replace(/\.+$/, "");
}

export async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(input);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function computeDomainHash(urlOrHost) {
  const host = normalizeHost(urlOrHost);
  if (!host) return "";
  const hex = await sha256Hex(host);
  return `sha256:${hex}`;
}

export async function computeSbHashPrefix(urlOrHost) {
  const host = normalizeHost(urlOrHost);
  if (!host) return "";
  const hex = await sha256Hex(`${host}/`);
  return hex.slice(0, 8);
}

export function generateEventId(prefix = "evt") {
  if (globalThis.crypto?.randomUUID) {
    return `${prefix}-${globalThis.crypto.randomUUID().slice(0, 12)}`;
  }
  return `${prefix}-${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
}
