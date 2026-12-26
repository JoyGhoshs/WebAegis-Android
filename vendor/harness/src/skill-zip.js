import zlib from 'node:zlib';

const EOCD_SIG = 0x06054b50;
const CENTRAL_SIG = 0x02014b50;
const LOCAL_SIG = 0x04034b50;

function findEocd(buf) {
  const min = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= min; i--) {
    if (buf.readUInt32LE(i) === EOCD_SIG) return i;
  }
  return -1;
}

export function readZipEntries(input, opts = {}) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (buf.length < 22) throw new Error('Invalid zip: file too small');
  const maxEntries = Number(opts.maxEntries) || 200;
  const maxEntryBytes = Number(opts.maxEntryBytes) || 2 * 1024 * 1024;
  const maxTotalBytes = Number(opts.maxTotalBytes) || 8 * 1024 * 1024;
  const eocd = findEocd(buf);
  if (eocd < 0) throw new Error('Invalid zip: end-of-central-directory record not found');
  const totalEntries = buf.readUInt16LE(eocd + 10);
  const centralSize = buf.readUInt32LE(eocd + 12);
  const centralOffset = buf.readUInt32LE(eocd + 16);
  if (totalEntries > maxEntries) throw new Error(`Zip has too many entries (${totalEntries}; max ${maxEntries})`);
  if (centralOffset + centralSize > buf.length) throw new Error('Invalid zip: central directory is out of bounds');
  const entries = [];
  let pos = centralOffset;
  let total = 0;
  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > buf.length || buf.readUInt32LE(pos) !== CENTRAL_SIG) throw new Error('Invalid zip: corrupt central directory entry');
    const flags = buf.readUInt16LE(pos + 8);
    const method = buf.readUInt16LE(pos + 10);
    const compSize = buf.readUInt32LE(pos + 20);
    const uncompSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localOffset = buf.readUInt32LE(pos + 42);
    if (compSize === 0xffffffff || uncompSize === 0xffffffff || localOffset === 0xffffffff) throw new Error('Zip64 archives are not supported');
    if (pos + 46 + nameLen + extraLen + commentLen > buf.length) throw new Error('Invalid zip: truncated central directory entry');
    const nameBuf = buf.subarray(pos + 46, pos + 46 + nameLen);
    const name = nameBuf.toString(flags & 0x800 ? 'utf8' : 'latin1').replace(/\\/g, '/');
    pos += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/')) continue;
    if (uncompSize > maxEntryBytes) throw new Error(`Zip entry too large: ${name}`);
    if (total + uncompSize > maxTotalBytes) throw new Error('Zip uncompressed size exceeds limit');
    if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== LOCAL_SIG) throw new Error(`Invalid zip: corrupt local header for ${name}`);
    const lNameLen = buf.readUInt16LE(localOffset + 26);
    const lExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    if (dataStart + compSize > buf.length) throw new Error(`Invalid zip: truncated data for ${name}`);
    const comp = buf.subarray(dataStart, dataStart + compSize);
    let data;
    if (method === 0) data = Buffer.from(comp);
    else if (method === 8) {
      try { data = zlib.inflateRawSync(comp, { maxOutputLength: maxEntryBytes }); } catch (e) { throw new Error(`Cannot inflate zip entry ${name}: ${e.message}`); }
    } else throw new Error(`Unsupported zip compression method ${method} for ${name}`);
    if (data.length > maxEntryBytes) throw new Error(`Zip entry too large after decompression: ${name}`);
    total += data.length;
    entries.push({ path: name, data });
  }
  return entries;
}
