#!/usr/bin/env node
// Locks a course file for this site's class server and publishes it with the site.
//
//   node tools/seal-course.mjs "My course file.json"
//
// It reads the class server's address from config.json, asks the server for its public key, writes course.bin and
// names it in config.json. Commit both. Never commit the course file itself: only course.bin, which cannot be read
// without the class server, which releases its key only for the passcode.
// Run it again after changing either API key on the class server (that changes the server's key), or to publish new material.
//
// Offline:  node tools/seal-course.mjs "My course file.json" --pubkey pubkey.json   (the JSON from <server>/v1/course-pubkey)
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createCipheriv, createECDH, hkdfSync, createHash } from 'node:crypto';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const source = args.find((a) => !a.startsWith('--') && a !== args[args.indexOf('--pubkey') + 1]);
const pubFile = args.includes('--pubkey') ? args[args.indexOf('--pubkey') + 1] : '';
if (!source) { console.error('Usage: node tools/seal-course.mjs <course file.json> [--pubkey pubkey.json]'); process.exit(1); }

const config = JSON.parse(readFileSync(join(root, 'config.json'), 'utf8'));
if (!config.proxy) { console.error('config.json has no class server ("proxy"). Set one first: only it can release the key.'); process.exit(1); }

const records = JSON.parse(readFileSync(source, 'utf8'));
if (!Array.isArray(records) || !records.some((r) => r && r.type === 'doc' && r.name && Array.isArray(r.chunks))) {
  console.error('That is not a course file: expected a JSON list with "doc" records.'); process.exit(1);
}
const plain = Buffer.from(JSON.stringify(records));

let pub;
if (pubFile) pub = JSON.parse(readFileSync(pubFile, 'utf8'));
else {
  const res = await fetch(config.proxy.replace(/\/+$/, '') + '/v1/course-pubkey');
  if (!res.ok) { console.error('The class server did not give its public key (HTTP ' + res.status + '). Is it deployed, with its keys set?'); process.exit(1); }
  pub = await res.json();
}
if (!pub || pub.kty !== 'EC' || pub.crv !== 'P-256' || !pub.x || !pub.y) { console.error('Unexpected public key.'); process.exit(1); }

// "ESC2" | ephemeral public key (65) | wrap nonce (12) | wrapped content key (48) | nonce (12) | AES-256-GCM ciphertext+tag
const serverPub = Buffer.concat([Buffer.from([4]), Buffer.from(pub.x, 'base64url'), Buffer.from(pub.y, 'base64url')]);
const eph = createECDH('prime256v1');
eph.generateKeys();
const wrapKey = Buffer.from(hkdfSync('sha256', eph.computeSecret(serverPub), Buffer.alloc(0), Buffer.from('earshot course wrap v1'), 32));
const contentKey = randomBytes(32);
const wrapIv = randomBytes(12), wc = createCipheriv('aes-256-gcm', wrapKey, wrapIv);
const wrapped = Buffer.concat([wc.update(contentKey), wc.final(), wc.getAuthTag()]);
const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', contentKey, iv);
const sealed = Buffer.concat([Buffer.from('ESC2'), eph.getPublicKey(), wrapIv, wrapped, iv, c.update(plain), c.final(), c.getAuthTag()]);

writeFileSync(join(root, 'course.bin'), sealed);
config.course = { file: 'course.bin', version: createHash('sha256').update(plain).update(String(pub.x)).digest('hex').slice(0, 12) };
writeFileSync(join(root, 'config.json'), JSON.stringify(config, null, 2) + '\n');
const docs = records.filter((r) => r && r.type === 'doc').length;
console.log('course.bin written: ' + docs + ' documents, ' + (sealed.length / 1024).toFixed(0) + ' KB, version ' + config.course.version + '. Commit course.bin and config.json.');
