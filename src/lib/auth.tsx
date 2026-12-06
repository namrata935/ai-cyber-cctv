import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export interface AuthUser { id: number; username: string; email: string; fullName: string; role: string }
export type AuthStatus = "loading" | "authed" | "anon";

interface Session { token: string; expiresAt: number; user: AuthUser }

const STORAGE_KEY = "vms.session";
// Same-origin proxy first (vite dev), then the Flask model server directly.
const BASES = ["/api/auth", ...[5005, 5006, 5007, 5008].map((p) => `http://127.0.0.1:${p}/api/auth`)];
let resolvedBase: string | null = null;

export class AuthRequestError extends Error {
  constructor(message: string, public offline = false) { super(message); }
}

async function request<T>(path: string, init: RequestInit = {}, token?: string): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) };
  const bases = resolvedBase ? [resolvedBase] : BASES;
  for (const base of bases) {
    let res: Response;
    try {
      res = await fetch(`${base}${path}`, { ...init, headers, signal: AbortSignal.timeout(6000) });
    } catch {
      continue; // network error: try next base
    }
    const ct = res.headers.get("content-type") ?? "";
    if (!ct.includes("application/json")) continue; // e.g. dev server HTML fallback
    resolvedBase = base;
    const body = await res.json();
    if (!res.ok) throw new AuthRequestError(body.message ?? "Request failed.");
    return body as T;
  }
  resolvedBase = null;
  throw new AuthRequestError("Can't reach the authentication service. Start the AI/model server (npm run model:serve) and try again.", true);
}

function readSession(): Session | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const s = JSON.parse(raw) as Session;
    return s.expiresAt * 1000 > Date.now() ? s : null;
  } catch { return null; }
}

interface AuthContextValue {
  status: AuthStatus;
  user: AuthUser | null;
  signIn: (username: string, password: string) => Promise<void>;
  signUp: (input: { fullName: string; username: string; email: string; password: string }) => Promise<void>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [user, setUser] = useState<AuthUser | null>(null);

  const store = (s: Session) => {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(s));
    setUser(s.user);
    setStatus("authed");
  };
  const clear = () => { localStorage.removeItem(STORAGE_KEY); setUser(null); setStatus("anon"); };

  // Restore the session on load by asking the server (the token may have been revoked or expired).
  useEffect(() => {
    const s = readSession();
    if (!s) { setStatus("anon"); return; }
    request<{ user: AuthUser }>("/me", { method: "GET" }, s.token)
      .then((r) => store({ ...s, user: r.user }))
      .catch(clear);
  }, []);

  const signIn = useCallback(async (username: string, password: string) => {
    store(await request<Session>("/login", { method: "POST", body: JSON.stringify({ username, password }) }));
  }, []);

  const signUp = useCallback(async (input: { fullName: string; username: string; email: string; password: string }) => {
    store(await request<Session>("/register", { method: "POST", body: JSON.stringify(input) }));
  }, []);

  const signOut = useCallback(async () => {
    const s = readSession();
    clear();
    if (s) await request("/logout", { method: "POST" }, s.token).catch(() => undefined);
  }, []);

  const value = useMemo(() => ({ status, user, signIn, signUp, signOut }), [status, user, signIn, signUp, signOut]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}

/** Only allow in-app redirects, never an absolute or protocol-relative URL. */
export function safeRedirect(value: unknown): string | undefined {
  return typeof value === "string" && value.startsWith("/") && !value.startsWith("//") && !value.startsWith("/login") ? value : undefined;
}
