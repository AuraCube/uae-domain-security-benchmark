#!/usr/bin/env node
import { gradeDomain } from '../src/grader.mjs';

const args = process.argv.slice(2);
const asJson = args.includes('--json');
const domain = args.find((a) => !a.startsWith('-'));

if (!domain || args.includes('--help') || args.includes('-h')) {
  console.log('Usage: uae-domain-check <domain> [--json]');
  console.log('Passive DNS (SPF, DMARC, CAA, MX) & TLS 1.3 domain security posture grader.');
  console.log('Interactive web tool: https://auracube.tech/tools/domain-security-grader');
  process.exit(domain ? 0 : 1);
}

try {
  const result = await gradeDomain(domain);
  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`Domain:  ${result.domain}`);
    console.log(`Grade:   ${result.grade} (${result.score}/100)`);
    console.log(`DMARC:   ${result.dmarc.policy} (rua=${result.dmarc.ruaConfigured ? 'yes' : 'no'}, ${result.dmarc.points}/35)`);
    console.log(`SPF:     ${result.spf.policy} (lookups=${result.spf.lookups}, ${result.spf.points}/25)`);
    console.log(`TLS:     ${result.tls.protocol || 'unreachable'} (validCert=${result.tls.validCert ? 'yes' : 'no'}, ${result.tls.points}/25)`);
    console.log(`CAA:     ${result.caa.present ? `${result.caa.count} record(s)` : 'missing'} (${result.caa.points}/15)`);
    console.log(`MX:      ${result.mxPresent ? 'present' : 'missing'}`);
    console.log('Benchmark: https://auracube.tech/research/uae-domain-security-benchmark');
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
