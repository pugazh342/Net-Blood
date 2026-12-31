export function authHeaders() {
  // When the deployment enables AI_NIDS_API_KEY, an operator can store the
  // shared secret in localStorage and the dashboard will send it automatically.
  try {
    const key = window.localStorage.getItem('ai_nids_api_key');
    return key ? { 'X-API-Key': key } : {};
  } catch {
    return {};
  }
}

export async function api(path, options = {}) {
  const { headers, ...requestOptions } = options;
  const response = await fetch(`/api${path}`, {
    ...requestOptions,
    headers: { 'Content-Type': 'application/json', ...authHeaders(), ...(headers || {}) },
  });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      message = body.detail || message;
    } catch {
      // The response may be a plain text error.
    }
    throw new Error(message);
  }
  return response.json();
}

export function formatNumber(value, compact = false) {
  const number = Number(value || 0);
  if (compact && number >= 1000000) return `${(number / 1000000).toFixed(1)}M`;
  if (compact && number >= 1000) return `${(number / 1000).toFixed(1)}K`;
  return new Intl.NumberFormat('en-US').format(Math.round(number));
}

export function formatBytes(value) {
  const number = Number(value || 0);
  if (number >= 1000000000) return `${(number / 1000000000).toFixed(1)} GB/s`;
  if (number >= 1000000) return `${(number / 1000000).toFixed(1)} MB/s`;
  if (number >= 1000) return `${(number / 1000).toFixed(1)} KB/s`;
  return `${number.toFixed(0)} B/s`;
}

export function formatTime(timestamp) {
  const date = new Date(Number(timestamp));
  const seconds = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (seconds < 5) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

export function formatClock(timestamp) {
  return new Date(Number(timestamp)).toLocaleTimeString('en-US', { hour12: false });
}

export function downloadText(filename, text, type = 'text/csv') {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}
