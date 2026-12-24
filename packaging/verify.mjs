// Verify this project's two-line usign Ed files with Node's native Ed25519.
// The stock verifier is also exercised independently inside the ARM64 lab.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createPublicKey, verify } from 'node:crypto';

const [directory, publicKey] = process.argv.slice(2);
function decode(path, size) {
    const lines = readFileSync(path, 'ascii').trimEnd().split(/\r?\n/);
    const bytes = Buffer.from(lines[1] || '', 'base64');
    if (lines.length !== 2 || !lines[0].startsWith('untrusted comment: ') ||
        bytes.length !== size || lines[1] !== bytes.toString('base64') || bytes.toString('ascii', 0, 2) !== 'Ed') {
        throw Error('Unsupported usign file: ' + path);
    }
    return bytes;
}
const pub = decode(publicKey, 42);
const key = createPublicKey({ format: 'jwk', key: {
    kty: 'OKP', crv: 'Ed25519', x: pub.subarray(10).toString('base64url'),
}});
for (const name of ['Packages', 'provenance.json', 'versions.json', 'SHA256SUMS']) {
    const file = join(directory, name);
    const sig = decode(file + '.sig', 74);
    if (!pub.subarray(0, 10).equals(sig.subarray(0, 10)) || !verify(null, readFileSync(file), key, sig.subarray(10))) {
        throw Error('Invalid signature: ' + name);
    }
}
console.log('PASS all four usign signatures with the project public key');
