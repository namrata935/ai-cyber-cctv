import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { AlertCircle, ArrowLeft, AtSign, Eye, EyeOff, KeyRound, Loader2, Lock, ShieldCheck, User } from "lucide-react";
import { useAuth, safeRedirect } from "@/lib/auth";
import { pageHead } from "@/lib/meta";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/login")({
  head: pageHead("Sign in", "Sign in to the Secure VMS command center."),
  validateSearch: (s: Record<string, unknown>): { redirect?: string } => {
    const redirect = safeRedirect(s["redirect"]);
    return redirect ? { redirect } : {};
  },
  component: LoginPage,
});

function strength(pw: string) {
  const checks = [pw.length >= 10, /[a-z]/.test(pw) && /[A-Z]/.test(pw), /\d/.test(pw), /[^A-Za-z0-9]/.test(pw)];
  const score = checks.filter(Boolean).length;
  return { score, label: ["Too weak", "Weak", "Fair", "Good", "Strong"][score] ?? "", checks };
}

function Field({ icon: Icon, label, children, hint }: { icon: typeof User; label: string; children: ReactNode; hint?: string | undefined }) {
  return (
    <label className="block">
      <span className="mb-2 block text-lg font-medium">{label}</span>
      <span className="group relative block">
        <Icon className="pointer-events-none absolute left-3.5 top-1/2 size-5 -translate-y-1/2 text-muted-foreground transition-colors group-focus-within:text-primary" />
        {children}
      </span>
      {hint && <span className="mt-1.5 block text-sm text-muted-foreground">{hint}</span>}
    </label>
  );
}

const inputCls = "h-14 w-full rounded-lg border border-input bg-transparent pl-12 pr-4 text-lg outline-none transition-colors placeholder:text-muted-foreground/70 focus:border-primary focus:ring-2 focus:ring-primary/30";

function LoginPage() {
  const { status, signIn, signUp } = useAuth();
  const navigate = useNavigate();
  const { redirect } = Route.useSearch();
  const [mode, setMode] = useState<"signin" | "signup">("signin");
  const [showPw, setShowPw] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({ fullName: "", username: "", email: "", password: "" });
  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) => setForm((f) => ({ ...f, [k]: e.target.value }));
  const pw = strength(form.password);

  useEffect(() => {
    if (status === "authed") void navigate({ to: redirect ?? "/overview", replace: true });
  }, [status, redirect, navigate]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (mode === "signin") await signIn(form.username, form.password);
      else await signUp(form);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid min-h-screen lg:grid-cols-[1fr_1fr]">
      <aside className="relative isolate hidden overflow-hidden border-r lg:block">
        <img src="/img/server-aisle.jpg" alt="A server aisle lit by green and blue status lights" className="absolute inset-0 -z-20 size-full object-cover" />
        <div className="absolute inset-0 -z-10 bg-[#080a12]/70" />
        <div className="flex h-full flex-col justify-between p-12 xl:p-16">
          <Link to="/" className="flex w-fit items-center gap-3">
            <span className="flex size-11 items-center justify-center rounded-xl bg-primary text-primary-foreground shadow-[0_6px_24px_-6px_var(--primary)]"><ShieldCheck className="size-6" /></span>
            <span className="text-xl font-semibold tracking-tight text-white">Secure VMS</span>
          </Link>
          <div>
            <h1 className="text-balance text-5xl font-semibold leading-[1.02] tracking-[-0.04em] text-white xl:text-6xl">See the attack, not three alarms.</h1>
            <p className="mt-6 max-w-lg text-xl leading-relaxed text-white/75">
              Sign in to see which camera, badge and network alerts belong to the same attack.
            </p>
            <div className="mt-10 flex max-w-md items-center gap-4 rounded-2xl border border-white/15 bg-[#0b0e19]/70 p-5 backdrop-blur-md">
              <span className="flex size-12 items-center justify-center rounded-xl bg-critical/20 text-critical"><AlertCircle className="size-6" /></span>
              <div><p className="text-lg font-medium">Critical · 4 signals matched</p><p className="font-mono text-sm text-white/55">Server room · 21:14</p></div>
            </div>
          </div>
          <span />
        </div>
      </aside>

      <main className="relative flex items-center justify-center overflow-hidden px-5 py-24 sm:px-10"><span aria-hidden className="pointer-events-none absolute -right-40 -top-40 size-[34rem] rounded-full bg-primary/15 blur-[120px]" />
        <Link to="/" className="absolute left-5 top-6 flex items-center gap-2 text-lg text-muted-foreground transition-colors hover:text-foreground sm:left-10">
          <ArrowLeft className="size-5" /> Back to home
        </Link>

        <div className="fade-up w-full max-w-[480px]">
          <h2 className="font-display text-4xl font-semibold tracking-tight">{mode === "signin" ? "Welcome back" : "Create your account"}</h2>
          <p className="mt-3 text-lg text-muted-foreground">
            {mode === "signin" ? "Sign in to continue to the command center." : "The first account created becomes the administrator."}
          </p>

          <div className="mt-8 grid grid-cols-2 gap-1 rounded-xl border bg-muted/50 p-1" role="tablist">
            {(["signin", "signup"] as const).map((m) => (
              <button key={m} role="tab" aria-selected={mode === m} type="button" onClick={() => { setMode(m); setError(null); }}
                className={cn("h-12 rounded-lg text-lg font-medium transition-colors", mode === m ? "bg-accent text-foreground shadow-[0_0_0_1px_var(--border)_inset]" : "text-muted-foreground hover:text-foreground")}>
                {m === "signin" ? "Sign in" : "Create account"}
              </button>
            ))}
          </div>

          <form onSubmit={submit} className="mt-7 space-y-5" noValidate>
            {mode === "signup" && (
              <>
                <Field icon={User} label="Full name"><input className={inputCls} value={form.fullName} onChange={set("fullName")} placeholder="Jordan Mehta" autoComplete="name" required /></Field>
                <Field icon={AtSign} label="Email"><input className={inputCls} type="email" value={form.email} onChange={set("email")} placeholder="you@company.com" autoComplete="email" required /></Field>
              </>
            )}
            <Field icon={User} label={mode === "signin" ? "Username or email" : "Username"} hint={mode === "signup" ? "3–32 characters: letters, numbers, . _ -" : undefined}>
              <input className={inputCls} value={form.username} onChange={set("username")} placeholder={mode === "signin" ? "username or email" : "j.mehta"} autoComplete="username" required />
            </Field>
            <Field icon={Lock} label="Password">
              <input className={cn(inputCls, "pr-12")} type={showPw ? "text" : "password"} value={form.password} onChange={set("password")} placeholder="••••••••••" autoComplete={mode === "signin" ? "current-password" : "new-password"} required />
              <button type="button" onClick={() => setShowPw((v) => !v)} aria-label={showPw ? "Hide password" : "Show password"} className="absolute right-3 top-1/2 -translate-y-1/2 rounded-md p-1 text-muted-foreground transition-colors hover:text-foreground">
                {showPw ? <EyeOff className="size-5" /> : <Eye className="size-5" />}
              </button>
            </Field>

            {mode === "signup" && form.password && (
              <div>
                <div className="flex gap-1.5">{[0, 1, 2, 3].map((i) => <span key={i} className={cn("h-1.5 flex-1 rounded-full transition-colors", i < pw.score ? (pw.score >= 3 ? "bg-success" : pw.score === 2 ? "bg-warning" : "bg-critical") : "bg-muted")} />)}</div>
                <p className="mt-2 text-sm text-muted-foreground">{pw.label} · use 10+ characters with upper and lower case, a number and a symbol</p>
              </div>
            )}

            {error && (
              <div role="alert" className="flex items-start gap-3 rounded-xl border border-critical/40 bg-critical/10 px-4 py-3.5 text-base text-critical">
                <AlertCircle className="mt-0.5 size-5 shrink-0" /><span>{error}</span>
              </div>
            )}

            <button type="submit" disabled={busy} className="flex h-14 w-full items-center justify-center gap-2 rounded-lg bg-primary text-lg font-medium text-primary-foreground transition-all hover:bg-[color-mix(in_oklab,var(--primary)_88%,white)] active:translate-y-px disabled:opacity-70">
              {busy ? <Loader2 className="size-5 animate-spin" /> : <KeyRound className="size-5" />}
              {busy ? "Please wait…" : mode === "signin" ? "Sign in" : "Create account"}
            </button>
          </form>

          <p className="mt-6 text-center text-sm leading-relaxed text-muted-foreground">
            Sessions expire after 8 hours. Accounts lock for 15 minutes after 5 failed attempts.
          </p>
        </div>
      </main>
    </div>
  );
}
