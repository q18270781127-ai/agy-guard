export function redactEndpointUrl(rawUrl: string): string {
  const raw = rawUrl.trim();
  try {
    const url = new URL(raw);
    if (url.host) {
      const auth = url.username || url.password ? "***@" : "";
      const hasQuery = url.search.length > 0 || raw.split("#", 1)[0]!.includes("?");
      const query = hasQuery ? "?[redacted]" : "";
      return url.protocol + "//" + auth + url.host + url.pathname + query;
    }
  } catch {
    // Fall back to defensive masking for invalid or templated URLs.
  }
  const withoutFragment = raw.split("#", 1)[0] ?? "";
  const query = withoutFragment.indexOf("?");
  const endpoint = query < 0 ? withoutFragment : withoutFragment.slice(0, query);
  return endpoint.replace(/^((?:[a-z][a-z0-9+.-]*:)?[\\/]{2,})?[^\\/]*@/i, "$1***@") +
    (query < 0 ? "" : "?[redacted]");
}

export function redactUrlsInText(text: string): string {
  return text.replace(/\b(?:https?|wss?):\/\/[^\s"'<>]+/gi, redactEndpointUrl);
}
