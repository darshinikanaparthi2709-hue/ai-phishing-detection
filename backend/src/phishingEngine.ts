export interface Indicator {
  code: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH';
  description: string;
  weight: number;
}

const SUSPICIOUS_TLDS = new Set(['.zip', '.mov', '.xyz', '.top', '.gq', '.ml', '.tk', '.cf', '.click', '.loan', '.work', '.support']);
const BRANDS = ['paypal', 'google', 'microsoft', 'apple', 'amazon', 'netflix', 'chase', 'binance', 'instagram', 'linkedin', 'github', 'dropbox', 'bank'];
const URGENCY = ['urgent', 'immediately', 'verify your account', 'suspended', 'locked', 'expire', 'click here', 'confirm password', 'wire transfer', 'gift card', 'unauthorized login', 'reset now', '24 hours'];

function shannonEntropy(str: string): number {
  const freq = new Map<string, number>();
  for (const ch of str) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let ent = 0;
  for (const c of freq.values()) {
    const p = c / str.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

/**
 * Pure offline static analysis — NEVER fetches or visits submitted URLs.
 */
export function analyzeUrlStatic(rawUrl: string) {
  const indicators: Indicator[] = [];
  let domain = rawUrl;
  let parsed: URL | null = null;
  try {
    parsed = new URL(rawUrl.startsWith('http') ? rawUrl : `http://${rawUrl}`);
    domain = parsed.hostname.toLowerCase();
  } catch {
    indicators.push({ code: 'MALFORMED_URL', severity: 'HIGH', description: 'URL structure is malformed or obfuscated.', weight: 30 });
  }

  if (parsed) {
    if (parsed.protocol !== 'https:') {
      indicators.push({ code: 'NO_HTTPS', severity: 'MEDIUM', description: 'Uses insecure HTTP rather than HTTPS.', weight: 15 });
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(domain)) {
      indicators.push({ code: 'IP_HOST', severity: 'HIGH', description: 'Uses a raw IPv4 address instead of a registered domain.', weight: 35 });
    }
    if (rawUrl.includes('@')) {
      indicators.push({ code: 'AT_REDIRECT', severity: 'HIGH', description: 'Contains "@" symbol commonly used to mask destination host.', weight: 30 });
    }
    if (domain.startsWith('xn--') || domain.includes('.xn--')) {
      indicators.push({ code: 'PUNYCODE_IDN', severity: 'HIGH', description: 'Uses punycode encoding (possible homoglyph spoof).', weight: 28 });
    }
    if (domain.split('.').length >= 4) {
      indicators.push({ code: 'EXCESS_SUBDOMAINS', severity: 'MEDIUM', description: 'Deep subdomain nesting often hides the true root domain.', weight: 18 });
    }
    for (const tld of SUSPICIOUS_TLDS) {
      if (domain.endsWith(tld)) {
        indicators.push({ code: 'RISKY_TLD', severity: 'MEDIUM', description: `Ends in high-abuse TLD (${tld}).`, weight: 22 });
        break;
      }
    }
    if (rawUrl.length > 75) {
      indicators.push({ code: 'LONG_URL', severity: 'LOW', description: 'Unusually long URL (>75 characters) can obscure parameters.', weight: 10 });
    }
    if (domain.length > 8 && shannonEntropy(domain) > 3.8) {
      indicators.push({ code: 'HIGH_ENTROPY', severity: 'MEDIUM', description: 'Random-looking domain characters suggest DGA or throwaway host.', weight: 16 });
    }
    const brandHit = BRANDS.find((b) => domain.includes(b) && !domain.endsWith(`${b}.com`) && !domain.endsWith(`.${b}.com`) && domain !== `${b}.com`);
    if (brandHit) {
      indicators.push({ code: 'BRAND_IMPERSONATION', severity: 'HIGH', description: `Domain references "${brandHit}" without matching its official root domain.`, weight: 32 });
    }
    if (/login|signin|verify|secure|update|wallet|account|password/i.test(parsed.pathname + parsed.search)) {
      indicators.push({ code: 'CREDENTIAL_PATH', severity: 'MEDIUM', description: 'URL path contains credential-harvesting keywords.', weight: 16 });
    }
  }

  const riskScore = Math.min(100, indicators.reduce((s, i) => s + i.weight, 0));
  const verdict: 'SAFE' | 'SUSPICIOUS' | 'PHISHING' = riskScore >= 60 ? 'PHISHING' : riskScore >= 25 ? 'SUSPICIOUS' : 'SAFE';
  return {
    domain,
    riskScore,
    verdict,
    summary: `Offline lexical analysis scored ${riskScore}/100 (${verdict}) with ${indicators.length} indicator(s). URL was NOT visited.`,
    indicators,
    engineUsed: 'engine:lexical-ml-v1',
  };
}

export function analyzeEmailStatic(input: { sender?: string; subject?: string; body: string }) {
  const indicators: Indicator[] = [];
  const text = `${input.subject || ''} ${input.body}`.toLowerCase();

  const urgencyHits = URGENCY.filter((u) => text.includes(u));
  if (urgencyHits.length > 0) {
    indicators.push({ code: 'URGENCY_LANGUAGE', severity: urgencyHits.length >= 2 ? 'HIGH' : 'MEDIUM', description: `Detected pressure/urgency phrases: ${urgencyHits.slice(0, 4).join(', ')}.`, weight: Math.min(35, urgencyHits.length * 14) });
  }
  if (/password|ssn|credit card|cvv|otp|seed phrase|pin code/i.test(text)) {
    indicators.push({ code: 'SENSITIVE_REQUEST', severity: 'HIGH', description: 'Requests highly sensitive credentials or financial codes.', weight: 34 });
  }
  const urlMatches = input.body.match(/https?:\/\/[^\s)]+/gi) || [];
  let worstUrl = 0;
  for (const u of urlMatches.slice(0, 5)) {
    const res = analyzeUrlStatic(u);
    if (res.riskScore > worstUrl) worstUrl = res.riskScore;
    if (res.riskScore >= 25) {
      indicators.push({ code: 'RISKY_EMBEDDED_URL', severity: res.riskScore >= 60 ? 'HIGH' : 'MEDIUM', description: `Contains risky link "${res.domain}" (${res.riskScore}/100).`, weight: Math.round(res.riskScore * 0.45) });
    }
  }
  if (input.sender) {
    const senderLower = input.sender.toLowerCase();
    const freeMail = /@(gmail|yahoo|hotmail|outlook)\.com$/i.test(senderLower);
    if (freeMail && BRANDS.some((b) => text.includes(b))) {
      indicators.push({ code: 'SENDER_MISMATCH', severity: 'HIGH', description: 'References a major brand/bank while sending from a free personal email provider.', weight: 26 });
    }
  }
  const riskScore = Math.min(100, indicators.reduce((s, i) => s + i.weight, 0));
  const verdict: 'SAFE' | 'SUSPICIOUS' | 'PHISHING' = riskScore >= 60 ? 'PHISHING' : riskScore >= 25 ? 'SUSPICIOUS' : 'SAFE';
  return {
    riskScore,
    verdict,
    summary: `Offline email heuristic scan scored ${riskScore}/100 (${verdict}) across ${indicators.length} indicator(s).`,
    indicators,
    engineUsed: 'engine:lexical-ml-v1',
  };
}
