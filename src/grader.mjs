import dns from 'node:dns';
import tls from 'node:tls';

export const SCORING_RUBRIC = Object.freeze({
  dmarcMaxPoints: 35,
  spfMaxPoints: 25,
  tlsMaxPoints: 25,
  caaMaxPoints: 15,
  totalPoints: 100,
});

export function normalizeDomain(input) {
  const cleaned = String(input || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/\.$/, '');
  if (!cleaned || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(cleaned)) {
    throw new Error(`Invalid domain name: ${input}`);
  }
  return cleaned;
}

export function countTopLevelSpfLookups(spfRecord) {
  const tokens = String(spfRecord || '').trim().split(/\s+/).slice(1);
  let count = 0;
  for (const token of tokens) {
    const normalized = token.replace(/^[+\-~?]/, '').toLowerCase();
    if (
      normalized === 'a' ||
      normalized.startsWith('a:') ||
      normalized.startsWith('a/') ||
      normalized === 'mx' ||
      normalized.startsWith('mx:') ||
      normalized.startsWith('mx/') ||
      normalized === 'ptr' ||
      normalized.startsWith('ptr:') ||
      normalized.startsWith('include:') ||
      normalized.startsWith('exists:') ||
      normalized.startsWith('redirect=')
    ) {
      count += 1;
    }
  }
  return count;
}

export function evaluateSpf(txtRecords) {
  const spfRecords = (txtRecords || []).filter((r) => /^v=spf1(?:\s|$)/i.test(String(r).trim()));
  if (spfRecords.length === 0) {
    return { present: false, valid: false, policy: 'missing', lookups: 0, points: 0 };
  }
  if (spfRecords.length > 1) {
    return { present: true, valid: false, policy: 'duplicate', lookups: 0, points: 5 };
  }
  const record = spfRecords[0].trim();
  const lookups = countTopLevelSpfLookups(record);
  const lower = record.toLowerCase();
  if (lookups > 10) {
    return { present: true, valid: false, policy: 'permerror_lookups', lookups, points: 5 };
  }
  if (/\s-all(?:\s|$)/.test(lower)) {
    return { present: true, valid: true, policy: 'hardfail', lookups, points: 25 };
  }
  if (/\s~all(?:\s|$)/.test(lower)) {
    return { present: true, valid: true, policy: 'softfail', lookups, points: 18 };
  }
  if (/\s\?all(?:\s|$)/.test(lower) || /\s\+all(?:\s|$)/.test(lower)) {
    return { present: true, valid: true, policy: 'permissive', lookups, points: 8 };
  }
  return { present: true, valid: true, policy: 'unspecified', lookups, points: 10 };
}

export function evaluateDmarc(txtRecords) {
  const dmarcRecords = (txtRecords || []).filter((r) => /^v=dmarc1(?:\s*;|$)/i.test(String(r).trim()));
  if (dmarcRecords.length === 0) {
    return { present: false, policy: 'missing', ruaConfigured: false, points: 0 };
  }
  const record = dmarcRecords[0].trim();
  const pMatch = record.match(/(?:^|;\s*)p\s*=\s*(none|quarantine|reject)\b/i);
  const policy = pMatch ? pMatch[1].toLowerCase() : 'invalid';
  const ruaConfigured = /(?:^|;\s*)rua\s*=\s*mailto:/i.test(record);
  let points = 0;
  if (policy === 'reject') points = 32 + (ruaConfigured ? 3 : 0);
  else if (policy === 'quarantine') points = 24 + (ruaConfigured ? 3 : 0);
  else if (policy === 'none') points = 10 + (ruaConfigured ? 3 : 0);
  return { present: true, policy, ruaConfigured, points };
}

export function evaluateCaa(caaRecords) {
  const count = Array.isArray(caaRecords) ? caaRecords.length : 0;
  return { present: count > 0, count, points: count > 0 ? 15 : 0 };
}

export function evaluateTls({ reachable, authorized, protocol }) {
  if (!reachable) {
    return { reachable: false, validCert: false, tls13: false, protocol: null, points: 0 };
  }
  const tls13 = protocol === 'TLSv1.3';
  const validCert = Boolean(authorized);
  let points = 0;
  if (validCert && tls13) points = 25;
  else if (validCert) points = 18;
  else if (tls13) points = 10;
  return { reachable: true, validCert, tls13, protocol: protocol || null, points };
}

export function scoreToGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export function computePosture({ spfTxt, dmarcTxt, caaRecords, mxRecords, tlsInfo }) {
  const spf = evaluateSpf(spfTxt);
  const dmarc = evaluateDmarc(dmarcTxt);
  const caa = evaluateCaa(caaRecords);
  const tlsResult = evaluateTls(tlsInfo);
  const mxPresent = Array.isArray(mxRecords) && mxRecords.length > 0;
  const score = Math.min(100, spf.points + dmarc.points + caa.points + tlsResult.points);
  return {
    score,
    grade: scoreToGrade(score),
    spf,
    dmarc,
    caa,
    mxPresent,
    tls: tlsResult,
  };
}

function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timeout after ${ms}ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

async function resolveSafe(fn, timeoutMs) {
  try {
    return await withTimeout(fn(), timeoutMs, 'dns');
  } catch {
    return [];
  }
}

async function probeTls(hostname, timeoutMs = 6500) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port: 443, servername: hostname, rejectUnauthorized: false, timeout: timeoutMs },
      () => {
        const protocol = socket.getProtocol();
        const authorized = socket.authorized;
        socket.end();
        resolve({ reachable: true, authorized, protocol });
      }
    );
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ reachable: false, authorized: false, protocol: null });
    });
    socket.on('error', () => {
      socket.destroy();
      resolve({ reachable: false, authorized: false, protocol: null });
    });
  });
}

export async function gradeDomain(rawDomain, { dnsServers = ['1.1.1.1', '8.8.8.8'], timeoutMs = 5000 } = {}) {
  const domain = normalizeDomain(rawDomain);
  const resolver = new dns.promises.Resolver();
  if (Array.isArray(dnsServers) && dnsServers.length > 0) {
    resolver.setServers(dnsServers);
  }
  const [rootTxtRaw, dmarcTxtRaw, caaRecords, mxRecords, tlsInfo] = await Promise.all([
    resolveSafe(() => resolver.resolveTxt(domain), timeoutMs),
    resolveSafe(() => resolver.resolveTxt(`_dmarc.${domain}`), timeoutMs),
    resolveSafe(() => resolver.resolveCaa(domain), timeoutMs),
    resolveSafe(() => resolver.resolveMx(domain), timeoutMs),
    probeTls(domain, timeoutMs + 1500),
  ]);
  const spfTxt = rootTxtRaw.map((chunks) => chunks.join(''));
  const dmarcTxt = dmarcTxtRaw.map((chunks) => chunks.join(''));
  return {
    domain,
    measuredAt: new Date().toISOString(),
    ...computePosture({ spfTxt, dmarcTxt, caaRecords, mxRecords, tlsInfo }),
  };
}
