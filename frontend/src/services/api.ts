const API_BASE: string =
  (import.meta.env.VITE_API_URL as string | undefined) ?? "http://127.0.0.1:8000/api/v1";

// Remove any token left by older builds. The session now lives in an HttpOnly cookie.
try {
  localStorage.removeItem("defaultbank.token");
} catch {
  // Browser storage may be blocked; the console works without it.
}

function readCookie(name: string): string {
  const prefix = `${name}=`;
  for (const part of document.cookie.split(";")) {
    const item = part.trim();
    if (item.startsWith(prefix)) {
      return decodeURIComponent(item.slice(prefix.length));
    }
  }
  return "";
}

function csrfHeaders(method: string): Record<string, string> {
  if (["GET", "HEAD", "OPTIONS"].includes(method.toUpperCase())) {
    return {};
  }
  const token = readCookie("db_csrf");
  return token ? { "X-CSRF-Token": token } : {};
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

type QueryValue = string | number | boolean | undefined | null;

export interface ApiOptions {
  method?: string;
  body?: unknown;
  query?: Record<string, QueryValue>;
}

export async function api<T = any>(path: string, options: ApiOptions = {}): Promise<T> {
  const url = new URL(API_BASE + path);
  if (options.query) {
    for (const [key, value] of Object.entries(options.query)) {
      if (value !== undefined && value !== null && value !== "") {
        url.searchParams.set(key, String(value));
      }
    }
  }
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...csrfHeaders(method),
  };
  let response: Response;
  try {
    response = await fetch(url.toString(), {
      method,
      headers,
      credentials: "include",
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
  } catch {
    throw new ApiError(0, "Cannot reach the backend API. Is it running?");
  }
  const text = await response.text();
  let data: any = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!response.ok) {
    let detail = data?.detail ?? `Request failed with status ${response.status}`;
    if (Array.isArray(detail)) {
      detail = detail.map((item: any) => item.msg ?? JSON.stringify(item)).join("; ");
    }
    throw new ApiError(response.status, String(detail));
  }
  return data as T;
}

export async function uploadAppBundle(appId: string, file: File): Promise<any> {
  const headers: Record<string, string> = {
    "Content-Type": "application/zip",
    ...csrfHeaders("POST"),
  };
  let response: Response;
  try {
    response = await fetch(`${API_BASE}/org/apps/${appId}/bundle`, {
      method: "POST",
      headers,
      credentials: "include",
      body: file,
    });
  } catch {
    throw new ApiError(0, "Cannot reach the backend API. Is it running?");
  }
  const text = await response.text();
  let data: any = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!response.ok) {
    let detail = data?.detail ?? `Upload failed with status ${response.status}`;
    if (Array.isArray(detail)) {
      detail = detail.map((item: any) => item.msg ?? JSON.stringify(item)).join("; ");
    }
    throw new ApiError(response.status, String(detail));
  }
  return data;
}

export async function downloadFile(path: string, query: Record<string, QueryValue>, filename: string): Promise<void> {
  const url = new URL(API_BASE + path);
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== null && value !== "") {
      url.searchParams.set(key, String(value));
    }
  }
  const response = await fetch(url.toString(), {
    credentials: "include",
  });
  if (!response.ok) {
    throw new ApiError(response.status, `Download failed with status ${response.status}`);
  }
  const blob = await response.blob();
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(link.href);
}
