import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';
import { PrismaClient } from '@prisma/client';
import { z } from 'zod';
import { analyzeEmailStatic, analyzeUrlStatic } from './phishingEngine';

dotenv.config();
const PORT = Number(process.env.PORT || 5006);
const SECRET = process.env.JWT_ACCESS_SECRET || 'dev-phishguard-secret';
const prisma = new PrismaClient();
export const app = express();
app.use(helmet());
app.use(cors({ origin: (process.env.CORS_ORIGIN || 'http://localhost:5178').split(','), credentials: true }));
app.use(express.json());

const auth = (req: express.Request, res: express.Response, next: express.NextFunction) => {
  const h = req.headers.authorization;
  if (!h?.startsWith('Bearer ')) { res.status(401).json({ success: false, message: 'Unauthorized' }); return; }
  try { (req as any).user = jwt.verify(h.slice(7), SECRET); next(); }
  catch { res.status(401).json({ success: false, message: 'Invalid token' }); }
};

app.get('/api/v1/health', async (_req, res) => {
  let db = 'disconnected';
  try { await prisma.$queryRaw`SELECT 1`; db = 'connected'; } catch {}
  res.json({ success: true, service: 'phishguard-backend', status: 'ok', database: db, externalUrlFetching: 'DISABLED_BY_DESIGN' });
});

app.post('/api/v1/auth/register', async (req, res) => {
  const d = z.object({ email: z.string().email(), password: z.string().min(8), fullName: z.string().min(2) }).parse(req.body);
  const exists = await prisma.user.findUnique({ where: { email: d.email } });
  if (exists) { res.status(409).json({ success: false, message: 'Email exists' }); return; }
  const user = await prisma.user.create({ data: { email: d.email, passwordHash: await bcrypt.hash(d.password, 10), fullName: d.fullName } });
  res.status(201).json({ success: true, data: { token: jwt.sign({ sub: user.id, email: user.email }, SECRET, { expiresIn: '24h' }), user: { id: user.id, email: user.email, fullName: user.fullName } } });
});

app.post('/api/v1/auth/login', async (req, res) => {
  const d = z.object({ email: z.string().email(), password: z.string().min(1) }).parse(req.body);
  const user = await prisma.user.findUnique({ where: { email: d.email } });
  if (!user || !(await bcrypt.compare(d.password, user.passwordHash))) { res.status(401).json({ success: false, message: 'Invalid credentials' }); return; }
  res.json({ success: true, data: { token: jwt.sign({ sub: user.id, email: user.email }, SECRET, { expiresIn: '24h' }), user: { id: user.id, email: user.email, fullName: user.fullName } } });
});

// Public preview OR authenticated persisted scan
app.post('/api/v1/scan/url', auth, async (req, res) => {
  const { url } = z.object({ url: z.string().min(4).max(2048) }).parse(req.body);
  const userId = (req as any).user.sub as string;
  const analysis = analyzeUrlStatic(url);
  const urlRow = await prisma.scannedUrl.create({ data: { userId, url, domain: analysis.domain } });
  const result = await prisma.detectionResult.create({
    data: {
      userId, targetType: 'URL', urlScanId: urlRow.id, riskScore: analysis.riskScore, verdict: analysis.verdict,
      summary: analysis.summary, engineUsed: analysis.engineUsed,
      indicators: { create: analysis.indicators },
    },
    include: { indicators: true },
  });
  await prisma.scanHistory.create({ data: { userId, resultId: result.id, label: analysis.domain } });
  res.status(201).json({ success: true, data: result });
});

app.post('/api/v1/scan/email', auth, async (req, res) => {
  const input = z.object({ sender: z.string().optional(), subject: z.string().optional(), body: z.string().min(5).max(20000) }).parse(req.body);
  const userId = (req as any).user.sub as string;
  const analysis = analyzeEmailStatic(input);
  const emailRow = await prisma.emailScan.create({ data: { userId, sender: input.sender || null, subject: input.subject || null, body: input.body } });
  const result = await prisma.detectionResult.create({
    data: {
      userId, targetType: 'EMAIL', emailScanId: emailRow.id, riskScore: analysis.riskScore, verdict: analysis.verdict,
      summary: analysis.summary, engineUsed: analysis.engineUsed,
      indicators: { create: analysis.indicators },
    },
    include: { indicators: true },
  });
  await prisma.scanHistory.create({ data: { userId, resultId: result.id, label: input.subject || input.sender || 'Email scan' } });
  res.status(201).json({ success: true, data: result });
});

app.get('/api/v1/history', auth, async (req, res) => {
  const items = await prisma.scanHistory.findMany({
    where: { userId: (req as any).user.sub },
    orderBy: { createdAt: 'desc' },
    include: { result: { include: { indicators: true } } },
    take: 50,
  });
  res.json({ success: true, data: items });
});

app.get('/api/v1/tips', (_req, res) => {
  res.json({
    success: true,
    data: [
      'Always verify the root domain before entering credentials — attackers use subdomains like paypal.com.verify.xyz.',
      'Never share OTPs, seed phrases, or passwords requested via urgent emails or SMS.',
      'Inspect sender addresses carefully; corporate alerts never originate from free personal webmail.',
      'Enable hardware-key or authenticator-app MFA on banking, email, and GitHub accounts.',
    ],
  });
});

if (process.env.NODE_ENV !== 'test') app.listen(PORT, () => console.log(`PhishGuard API on :${PORT}`));
