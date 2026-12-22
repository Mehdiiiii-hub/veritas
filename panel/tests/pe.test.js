// Compares the browser PE parser with pefile on real executables.
// Usage: node tests/pe.test.js <oracle.json>
const fs = require('fs');
const { parsePE, sha1Hex, PEError } = require('../static/js/pe.js');

(async () => {
  const oracle = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  let fail = 0, withVersion = 0;
  for (const ref of oracle) {
    const buf = fs.readFileSync(ref.path);
    const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    const r = parsePE(ab);
    const got = {
      sha1: await sha1Hex(ab), dps: r.dpsString, pcasvc: r.pcasvcString,
      ProductName: r.versionInfo.ProductName || '', FileDescription: r.versionInfo.FileDescription || '',
      InternalName: r.versionInfo.InternalName || '',
    };
    if (ref.ProductName || ref.FileDescription) withVersion++;
    for (const k of Object.keys(got)) {
      if (got[k] !== ref[k]) { fail++; console.log(`MISMATCH ${ref.path} ${k}: js=${JSON.stringify(got[k])} pefile=${JSON.stringify(ref[k])}`); }
    }
  }
  // Non-PE input must raise a PEError, not crash.
  for (const bad of [Buffer.from('hello world'), Buffer.alloc(200)]) {
    try { parsePE(bad.buffer.slice(bad.byteOffset, bad.byteOffset + bad.length)); fail++; console.log('MISMATCH: accepted non-PE'); }
    catch (e) { if (!(e instanceof PEError)) { fail++; console.log('MISMATCH: wrong error', e); } }
  }
  console.log(`${oracle.length} files checked (${withVersion} with version info), ${fail} mismatches`);
  process.exit(fail ? 1 : 0);
})();
