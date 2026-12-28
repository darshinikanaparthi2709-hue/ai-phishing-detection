import React, { useEffect, useState } from 'react';
import axios from 'axios';
import { ShieldAlert, ShieldCheck, Link2, Mail, LogOut, Info } from 'lucide-react';

const API = import.meta.env.VITE_API_URL || 'http://localhost:5006/api/v1';
const api = axios.create({ baseURL: API });
api.interceptors.request.use((c) => { const t = localStorage.getItem('pg_token'); if (t) c.headers.Authorization = `Bearer ${t}`; return c; });

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem('pg_token') || '');
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [fullName, setFullName] = useState('');
  const [tab, setTab] = useState<'url' | 'email'>('url');
  const [url, setUrl] = useState('');
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [latest, setLatest] = useState<any>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [tips, setTips] = useState<string[]>([]);

  useEffect(() => { api.get('/tips').then((r) => setTips(r.data.data || [])).catch(() => {}); }, []);
  const loadHist = () => api.get('/history').then((r) => setHistory(r.data.data || [])).catch(() => {});
  useEffect(() => { if (token) loadHist(); }, [token]);

  const submitScan = async (e: React.FormEvent) => {
    e.preventDefault();
    const r = tab === 'url'
      ? await api.post('/scan/url', { url })
      : await api.post('/scan/email', { sender, subject, body });
    setLatest(r.data.data); loadHist();
  };

  if (!token) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 p-4 text-slate-100">
        <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-7">
          <div className="mb-4 flex items-center gap-2.5"><div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-600"><ShieldAlert className="h-5 w-5" /></div><div><h1 className="font-extrabold">PhishGuard AI</h1><p className="text-xs text-slate-400">Offline URL & Email Threat Scanner</p></div></div>
          <form onSubmit={async (e) => { e.preventDefault(); const r = await api.post(mode === 'login' ? '/auth/login' : '/auth/register', mode === 'login' ? { email, password } : { email, password, fullName }); localStorage.setItem('pg_token', r.data.data.token); setToken(r.data.data.token); }} className="space-y-3">
            {mode === 'register' && <input required placeholder="Full Name" className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm" value={fullName} onChange={(e) => setFullName(e.target.value)} />}
            <input required type="email" placeholder="Email" className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm" value={email} onChange={(e) => setEmail(e.target.value)} />
            <input required type="password" placeholder="Password" className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm" value={password} onChange={(e) => setPassword(e.target.value)} />
            <button className="w-full rounded-xl bg-cyan-600 py-2.5 text-sm font-semibold hover:bg-cyan-500">{mode === 'login' ? 'Sign In' : 'Create Account'}</button>
          </form>
          <button onClick={() => setMode(mode === 'login' ? 'register' : 'login')} className="mt-4 w-full text-center text-xs text-cyan-400 hover:underline">{mode === 'login' ? 'Create account' : 'Sign in instead'}</button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="flex h-16 items-center justify-between border-b border-slate-800 bg-slate-900 px-6">
        <div className="flex items-center gap-2"><ShieldAlert className="h-5 w-5 text-cyan-400" /><span className="font-extrabold">PhishGuard AI</span><span className="ml-2 rounded-full bg-cyan-950 px-2.5 py-0.5 text-[10px] text-cyan-300 border border-cyan-800">Offline Static Mode</span></div>
        <button onClick={() => { localStorage.removeItem('pg_token'); setToken(''); }} className="rounded-xl border border-slate-700 p-2"><LogOut className="h-4 w-4" /></button>
      </header>
      <main className="mx-auto grid max-w-6xl gap-6 p-6 lg:grid-cols-3">
        <div className="space-y-5 lg:col-span-2">
          <div className="flex gap-2">
            <button onClick={() => setTab('url')} className={`inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-sm font-semibold ${tab === 'url' ? 'bg-cyan-600 text-white' : 'bg-slate-900 text-slate-400 border border-slate-800'}`}><Link2 className="h-4 w-4" />Analyze URL</button>
            <button onClick={() => setTab('email')} className={`inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-sm font-semibold ${tab === 'email' ? 'bg-cyan-600 text-white' : 'bg-slate-900 text-slate-400 border border-slate-800'}`}><Mail className="h-4 w-4" />Analyze Email</button>
          </div>
          <form onSubmit={submitScan} className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900 p-5">
            {tab === 'url' ? (
              <input required placeholder="https://example-suspicious-link.xyz/login" value={url} onChange={(e) => setUrl(e.target.value)} className="w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 text-sm" />
            ) : (
              <>
                <input placeholder="Sender email (e.g. alerts@gmail.com)" value={sender} onChange={(e) => setSender(e.target.value)} className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm" />
                <input placeholder="Subject line" value={subject} onChange={(e) => setSubject(e.target.value)} className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm" />
                <textarea required placeholder="Paste suspicious email body..." value={body} onChange={(e) => setBody(e.target.value)} className="min-h-[120px] w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm" />
              </>
            )}
            <button className="rounded-xl bg-cyan-600 px-5 py-2.5 text-sm font-semibold hover:bg-cyan-500">Run Safe Offline Scan</button>
            <p className="text-[11px] text-slate-400">Safety guarantee: PhishGuard never visits or fetches submitted URLs.</p>
          </form>

          {latest && (
            <div className="rounded-2xl border border-slate-800 bg-slate-900 p-5">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-bold">Risk Score: {latest.riskScore}/100</h2>
                <span className={`rounded-full px-3 py-1 text-xs font-bold ${latest.verdict === 'PHISHING' ? 'bg-rose-950 text-rose-300 border border-rose-700' : latest.verdict === 'SUSPICIOUS' ? 'bg-amber-950 text-amber-300 border border-amber-700' : 'bg-emerald-950 text-emerald-300 border border-emerald-700'}`}>{latest.verdict}</span>
              </div>
              <p className="mt-2 text-xs text-slate-300">{latest.summary}</p>
              <div className="mt-3 space-y-2">
                {(latest.indicators || []).map((i: any) => (
                  <div key={i.id} className="rounded-xl bg-slate-950 p-3 text-xs"><b className="text-cyan-400">{i.code}</b> ({i.severity}, +{i.weight}) — {i.description}</div>
                ))}
              </div>
            </div>
          )}
        </div>

        <aside className="space-y-4">
          <div className="rounded-2xl border border-slate-800 bg-slate-900 p-5">
            <h2 className="mb-3 flex items-center gap-1.5 text-sm font-bold"><Info className="h-4 w-4 text-cyan-400" />Security Tips</h2>
            <ul className="space-y-2 text-xs text-slate-300">{tips.map((t, idx) => <li key={idx} className="flex gap-2"><ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />{t}</li>)}</ul>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900 p-5">
            <h2 className="mb-3 text-sm font-bold">Recent Scans</h2>
            <div className="space-y-2 text-xs">{history.slice(0, 8).map((h) => <div key={h.id} className="flex justify-between border-t border-slate-800 pt-2"><span className="truncate pr-2">{h.label}</span><span className="font-bold">{h.result?.riskScore}/100</span></div>)}</div>
          </div>
        </aside>
      </main>
    </div>
  );
}
