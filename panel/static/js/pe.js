/*
 * Veritas — in-browser PE (.exe / .dll) parser for the String Builder.
 *
 * Extracts, without uploading the file anywhere:
 *   - SHA-1 of the file bytes
 *   - DPS string     : PE TimeDateStamp formatted as a date
 *   - PcaSvc string  : PE SizeOfImage as an 8-character hex value
 *   - Client name    : version info ProductName -> FileDescription -> InternalName
 *
 * TimeDateStamp and SizeOfImage live in the PE header, so they survive renaming
 * and still match repacked copies of the same build.
 *
 * Works in the browser (window.VeritasPE) and in Node (module.exports) for tests.
 */
(function (root) {
  'use strict';

  // Output formats — change here if your detection strings use another layout.
  const FORMATS = {
    // DPS keeps "!!file.exe!YYYY/MM/DD:HH:MM:SS!..." entries; we match the date part.
    dps(date) {
      const p = (n) => String(n).padStart(2, '0');
      return `${date.getUTCFullYear()}/${p(date.getUTCMonth() + 1)}/${p(date.getUTCDate())}` +
             `:${p(date.getUTCHours())}:${p(date.getUTCMinutes())}:${p(date.getUTCSeconds())}`;
    },
    pcasvc(sizeOfImage) {
      return sizeOfImage.toString(16).padStart(8, '0');
    },
  };

  const MACHINES = { 0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'ARM64', 0x1c4: 'ARM' };
  const RT_VERSION = 16;

  class PEError extends Error {}

  function parsePE(buffer) {
    const bytes = new Uint8Array(buffer);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const len = bytes.length;

    const need = (off, n, what) => {
      if (off < 0 || off + n > len) throw new PEError(`Truncated file (${what})`);
    };
    const u16 = (off) => { need(off, 2, 'u16'); return view.getUint16(off, true); };
    const u32 = (off) => { need(off, 4, 'u32'); return view.getUint32(off, true); };

    // DOS header
    if (len < 64 || bytes[0] !== 0x4d || bytes[1] !== 0x5a) throw new PEError('Not a PE file (missing MZ header)');
    const peOff = u32(0x3c);
    need(peOff, 24, 'PE header');
    if (u32(peOff) !== 0x00004550) throw new PEError('Not a PE file (missing PE signature)');

    // COFF header
    const coff = peOff + 4;
    const machine = u16(coff);
    const numberOfSections = u16(coff + 2);
    const timeDateStamp = u32(coff + 4);
    const sizeOfOptionalHeader = u16(coff + 16);
    const characteristics = u16(coff + 18);

    // Optional header
    const opt = coff + 20;
    const magic = u16(opt);
    if (magic !== 0x10b && magic !== 0x20b) throw new PEError('Unknown optional header');
    const is64 = magic === 0x20b;
    const sizeOfImage = u32(opt + 56);
    const numberOfRvaAndSizes = u32(opt + (is64 ? 108 : 92));
    const dataDirs = opt + (is64 ? 112 : 96);

    // Section table
    const sections = [];
    const secTable = opt + sizeOfOptionalHeader;
    for (let i = 0; i < numberOfSections; i++) {
      const s = secTable + i * 40;
      need(s, 40, 'section table');
      sections.push({
        virtualSize: u32(s + 8),
        virtualAddress: u32(s + 12),
        sizeOfRawData: u32(s + 16),
        pointerToRawData: u32(s + 20),
      });
    }
    const rvaToOffset = (rva) => {
      for (const s of sections) {
        const span = Math.max(s.virtualSize, s.sizeOfRawData);
        if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
          return rva - s.virtualAddress + s.pointerToRawData;
        }
      }
      return -1;
    };

    let versionInfo = {};
    try {
      if (numberOfRvaAndSizes > 2) {
        const resRva = u32(dataDirs + 2 * 8);
        if (resRva) versionInfo = readVersionInfo(bytes, u16, u32, rvaToOffset(resRva), rvaToOffset);
      }
    } catch (e) {
      versionInfo = {}; // a broken resource section must not block the header fields
    }

    const date = new Date(timeDateStamp * 1000);
    const suggestedClient =
      versionInfo.ProductName || versionInfo.FileDescription || versionInfo.InternalName || '';

    return {
      machine: MACHINES[machine] || `0x${machine.toString(16)}`,
      is64,
      isDll: (characteristics & 0x2000) !== 0,
      timeDateStamp,
      compiledAt: date.toISOString(),
      sizeOfImage,
      dpsString: FORMATS.dps(date),
      pcasvcString: FORMATS.pcasvc(sizeOfImage),
      versionInfo,
      suggestedClient: suggestedClient.trim(),
    };
  }

  // Walk the resource tree: type RT_VERSION -> first name -> first language -> data.
  function readVersionInfo(bytes, u16, u32, resBase, rvaToOffset) {
    if (resBase < 0) return {};

    const entries = (dirOff) => {
      const named = u16(dirOff + 12);
      const ids = u16(dirOff + 14);
      const out = [];
      for (let i = 0; i < named + ids && i < 4096; i++) {
        const e = dirOff + 16 + i * 8;
        out.push({ name: u32(e), data: u32(e + 4) });
      }
      return out;
    };
    const isDir = (e) => (e.data & 0x80000000) !== 0;
    const target = (e) => resBase + (e.data & 0x7fffffff);

    const typeEntry = entries(resBase).find((e) => !(e.name & 0x80000000) && e.name === RT_VERSION);
    if (!typeEntry || !isDir(typeEntry)) return {};
    const nameEntry = entries(target(typeEntry))[0];
    if (!nameEntry || !isDir(nameEntry)) return {};
    const langEntry = entries(target(nameEntry))[0];
    if (!langEntry || isDir(langEntry)) return {};

    const dataEntry = target(langEntry);
    const blobOff = rvaToOffset(u32(dataEntry));
    const blobSize = u32(dataEntry + 4);
    if (blobOff < 0 || blobSize === 0 || blobOff + blobSize > bytes.length) return {};
    const blob = bytes.subarray(blobOff, blobOff + blobSize);

    const out = {};
    for (const key of ['ProductName', 'FileDescription', 'InternalName', 'OriginalFilename', 'CompanyName', 'FileVersion']) {
      const v = readVersionString(blob, key);
      if (v) out[key] = v;
    }
    return out;
  }

  // In a version String structure the value follows the UTF-16 key, padded to 4 bytes.
  function readVersionString(blob, key) {
    const needle = new Uint8Array((key.length + 1) * 2);
    for (let i = 0; i < key.length; i++) needle[i * 2] = key.charCodeAt(i);

    outer: for (let i = 6; i + needle.length <= blob.length; i += 2) {
      for (let j = 0; j < needle.length; j++) if (blob[i + j] !== needle[j]) continue outer;
      const valueLength = blob[i - 4] | (blob[i - 3] << 8); // wValueLength, in characters
      if (valueLength === 0) return '';
      let p = (i + needle.length + 3) & ~3;
      let s = '';
      while (p + 1 < blob.length && s.length < 256) {
        const c = blob[p] | (blob[p + 1] << 8);
        if (c === 0) break;
        s += String.fromCharCode(c);
        p += 2;
      }
      return s.trim();
    }
    return '';
  }

  async function sha1Hex(buffer) {
    const subtle = (root.crypto && root.crypto.subtle) || (typeof require === 'function' && require('crypto').webcrypto.subtle);
    if (!subtle) throw new Error('SHA-1 needs a secure context (HTTPS or localhost)');
    const digest = await subtle.digest('SHA-1', buffer);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  }

  const api = { parsePE, sha1Hex, PEError, FORMATS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.VeritasPE = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
