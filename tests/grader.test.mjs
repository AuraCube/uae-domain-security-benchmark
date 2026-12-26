import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { computePosture, countTopLevelSpfLookups, normalizeDomain, scoreToGrade } from '../src/grader.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

test('normalizes URLs and rejects invalid hostnames', () => {
  assert.equal(normalizeDomain('https://AuraCube.Tech/pricing'), 'auracube.tech');
  assert.equal(normalizeDomain('example.ae.'), 'example.ae');
  assert.throws(() => normalizeDomain('not a domain'));
});

test('counts SPF DNS lookup mechanisms accurately', () => {
  assert.equal(
    countTopLevelSpfLookups('v=spf1 include:_spf.google.com include:spf.protection.outlook.com mx ip4:1.2.3.4 -all'),
    3
  );
});

test('computes A+ (100/100) for hardened DMARC/SPF/CAA/TLS 1.3 domain', () => {
  const res = computePosture({
    spfTxt: ['v=spf1 include:_spf.example.com -all'],
    dmarcTxt: ['v=DMARC1; p=reject; rua=mailto:dmarc@example.ae'],
    caaRecords: [{ critical: 0, issue: 'letsencrypt.org' }],
    mxRecords: [{ exchange: 'mail.example.ae', priority: 10 }],
    tlsInfo: { reachable: true, authorized: true, protocol: 'TLSv1.3' },
  });
  assert.equal(res.score, 100);
  assert.equal(res.grade, 'A+');
  assert.equal(res.mxPresent, true);
});

test('penalizes missing DMARC, softfail SPF, and missing CAA', () => {
  const res = computePosture({
    spfTxt: ['v=spf1 include:_spf.example.com ~all'],
    dmarcTxt: [],
    caaRecords: [],
    mxRecords: [],
    tlsInfo: { reachable: true, authorized: true, protocol: 'TLSv1.2' },
  });
  assert.equal(res.score, 36);
  assert.equal(res.grade, 'F');
});

test('grade thresholds map cleanly', () => {
  assert.equal(scoreToGrade(95), 'A+');
  assert.equal(scoreToGrade(85), 'A');
  assert.equal(scoreToGrade(70), 'B');
  assert.equal(scoreToGrade(55), 'C');
  assert.equal(scoreToGrade(40), 'D');
  assert.equal(scoreToGrade(39), 'F');
});

test('published CC BY 4.0 benchmark dataset is anonymized and consistent', () => {
  const json = JSON.parse(
    fs.readFileSync(path.join(root, 'data', 'uae-domain-security-benchmark.json'), 'utf8')
  );
  assert.equal(json.sample_size, 36);
  assert.equal(json.metrics.dmarc_reject.pct, 66.7);
  assert.equal(json.metrics.caa_present.pct, 16.7);
  assert.equal(json.sector_aggregates.length, 6);
  assert.equal('domains' in json, false);
});
