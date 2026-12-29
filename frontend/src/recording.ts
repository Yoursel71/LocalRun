// Recording mode: a bigger, privacy-masked view for screen capture. Masking happens
// where API data enters the UI, so every panel (and the CSV export) shows masked values.
const STORAGE_KEY = "localrun-recording";
const KEEP_USERS = new Set(["public", "default", "all users", "default user"]);
const users = new Set<string>();
const hosts = new Set<string>();
const domains = new Set<string>();

let active = read();
apply();

function read() {
  try {
    return localStorage.getItem(STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

function apply() {
  document.documentElement.classList.toggle("recording", active);
}

export const isRecording = () => active;

export function setRecording(next: boolean) {
  active = next;
  apply();
  try {
    localStorage.setItem(STORAGE_KEY, next ? "1" : "0");
  } catch {
    // Private windows may refuse storage; the mode still works for this page.
  }
}

const maskDomain = (domain: string) => {
  const labels = domain.split(".");
  return labels
    .map((label, index) =>
      index === labels.length - 1 ? label : `${label.slice(0, 2)}•••`,
    )
    .join(".");
};

const escapeRegExp = (value: string) =>
  value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function replaceKnown(text: string, known: Set<string>, mask: (value: string) => string) {
  if (!known.size) return text;
  // Longest first, so a subdomain is masked before its parent.
  const pattern = [...known]
    .sort((left, right) => right.length - left.length)
    .map(escapeRegExp)
    .join("|");
  return text.replace(
    new RegExp(`(?<![\\w-])(?:${pattern})(?![\\w-])`, "gi"),
    (match) => mask(match),
  );
}

const USER_PATH = /(\\+Users\\+|\/home\/)([^\\/"']+)/gi;
const IPV4 = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}(?![\d.])/g;
const IPV6 = /(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}(?::?[0-9a-f]{1,4}){1,6}(?![\w:])/gi;
const URL_HOST = /(\b[a-z][a-z0-9+.-]*:\/\/)([^/\s"':]+)/gi;
const HASH = /\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b/gi;

function learn(value: unknown, key = "", parent: Record<string, unknown> = {}) {
  if (typeof value === "string") {
    const isHost =
      key === "domain" ||
      key.endsWith("indicators") ||
      (key === "value" && parent.type === "domain");
    if (isHost && value.includes(".") && !/^[\d.]+$/.test(value)) domains.add(value);
    if (key === "hostname" && value.length > 2) hosts.add(value);
    for (const match of value.matchAll(USER_PATH))
      if (match[2].length > 2 && !KEEP_USERS.has(match[2].toLowerCase()))
        users.add(match[2]);
  } else if (Array.isArray(value)) {
    value.forEach((item) =>
      learn(item, key === "domains" ? "domain" : key, parent),
    );
  } else if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    Object.entries(record).forEach(([name, item]) => learn(item, name, record));
  }
}

function maskText(text: string) {
  let result = text
    .replace(USER_PATH, (match, prefix: string, name: string) =>
      KEEP_USERS.has(name.toLowerCase()) ? match : `${prefix}user`,
    )
    .replace(URL_HOST, (_match, scheme: string, host: string) =>
      /^[\d.]+$/.test(host) ? scheme + host : scheme + maskDomain(host),
    );
  result = replaceKnown(result, domains, maskDomain);
  result = replaceKnown(result, hosts, () => "LAB-PC");
  result = replaceKnown(result, users, () => "user");
  return result
    .replace(HASH, (hash) => `${hash.slice(0, 6)}…`)
    .replace(IPV4, (ip, a: string, b: string) =>
      a === "127" || a === "0" ? ip : `${a}.${b}.x.x`,
    )
    .replace(IPV6, (match) => (match === "::1" ? match : "[ipv6]"));
}

// Values the UI sends back or compares must stay exact.
const KEEP_KEYS = /(^|_)(ids?|at|timestamp|event|seen)$/;

function walk(value: unknown, key = ""): unknown {
  if (typeof value === "string")
    return KEEP_KEYS.test(key) ? value : maskText(value);
  if (Array.isArray(value)) return value.map((item) => walk(item, key));
  if (value && typeof value === "object")
    return Object.fromEntries(
      Object.entries(value).map(([name, item]) => [name, walk(item, name)]),
    );
  return value;
}

// Downloads built by the backend. The Markdown report is plain text from the backend, with defanged ("a[.]b") indicators
// and escaped underscores ("lab\_user") that would otherwise hide known names. Sigma rules
// carry the case name, file names, and registry paths.
export function maskDownload(report: string) {
  if (!active) return report;
  const text = report.replaceAll("[.]", ".").replaceAll("\\_", "_");
  for (const [, value] of text.matchAll(/^\| domain \| `([^`]+)`/gm))
    if (value.includes(".")) domains.add(value);
  learn(text);
  return maskText(text);
}

export function maskForRecording<T>(data: T): T {
  if (!active) return data;
  learn(data);
  return walk(data) as T;
}
