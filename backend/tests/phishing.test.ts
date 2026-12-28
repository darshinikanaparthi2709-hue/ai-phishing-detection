import { describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../src/app';
import { analyzeEmailStatic, analyzeUrlStatic } from '../src/phishingEngine';

describe('PhishGuard AI Offline Detection Engine', () => {
  it('health confirms external URL fetching is disabled by design', async () => {
    const r = await request(app).get('/api/v1/health');
    expect(r.status).toBe(200);
    expect(r.body.externalUrlFetching).toBe('DISABLED_BY_DESIGN');
  });

  it('flags obvious phishing impersonation URL without fetching it', () => {
    const res = analyzeUrlStatic('http://192.168.1.10@paypal-secure-login.verify.xyz/signin?update=account');
    expect(res.verdict).toBe('PHISHING');
    expect(res.riskScore).toBeGreaterThanOrEqual(60);
    expect(res.indicators.some((i) => i.code === 'BRAND_IMPERSONATION')).toBe(true);
    expect(res.indicators.some((i) => i.code === 'RISKY_TLD')).toBe(true);
  });

  it('classifies clean official HTTPS URL as SAFE', () => {
    const res = analyzeUrlStatic('https://github.com/openai');
    expect(res.verdict).toBe('SAFE');
    expect(res.riskScore).toBeLessThan(25);
  });

  it('detects urgent credential-harvesting phishing email', () => {
    const res = analyzeEmailStatic({
      sender: 'alerts@gmail.com',
      subject: 'URGENT: Account suspended',
      body: 'Verify your account immediately within 24 hours by entering your password at http://paypal.verify.click/login',
    });
    expect(res.verdict).toBe('PHISHING');
    expect(res.indicators.some((i) => i.code === 'SENSITIVE_REQUEST')).toBe(true);
    expect(res.indicators.some((i) => i.code === 'SENDER_MISMATCH')).toBe(true);
  });
});
