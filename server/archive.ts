import { createReadStream } from 'node:fs';
import { crc32 } from 'node:zlib';
import yauzl from 'yauzl';
import { HubError } from '../shared/schema';
import { archivePath, executableContent, riskyLua } from '../shared/archive-policy';

export async function validateArchive(filename: string): Promise<{ files: number; unpackedBytes: number }> {
  const magic = await new Promise<Buffer>((resolve, reject) => {
    const stream = createReadStream(filename, { start: 0, end: 3 }); const chunks: Buffer[] = [];
    stream.on('data', c => chunks.push(c as Buffer)); stream.on('end', () => resolve(Buffer.concat(chunks))); stream.on('error', reject);
  });
  if (!magic.equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) throw new HubError('INVALID_ZIP', 'This file is not a supported ZIP archive.');
  return new Promise((resolve, reject) => {
    yauzl.open(filename, { lazyEntries: true, decodeStrings: true, validateEntrySizes: true, autoClose: true }, (error, zip) => {
      if (error || !zip) return reject(new HubError('INVALID_ZIP', 'The ZIP archive is damaged.'));
      if (zip.entryCount > 100000) { zip.close(); return reject(new HubError('UNSAFE_ZIP', 'This ZIP has too many entries.')); }
      let files = 0, unpackedBytes = 0, modContent = false, done = false;
      const names = new Set<string>();
      const fail = (message: string, code = 'UNSAFE_ZIP') => { if (done) return; done = true; zip.close(); reject(new HubError(code, message)); };
      zip.on('error', () => fail('The ZIP archive could not be verified.'));
      zip.on('entry', async (entry: yauzl.Entry) => {
        if (done) return;
        let name: string;
        try { name = archivePath(entry.fileName); } catch { return fail('The ZIP contains a file path that is unsafe on Windows.'); }
        const unixMode = entry.externalFileAttributes >>> 16;
        if (![0, 0x8000, 0x4000].includes(unixMode & 0xf000) || entry.externalFileAttributes & 0x400 || entry.generalPurposeBitFlag & 1) return fail('Encrypted files, links and special device files are not supported.');
        if (names.has(name.toLowerCase())) return fail('The ZIP contains duplicate file paths.');
        names.add(name.toLowerCase());
        if (name.endsWith('/')) { if (entry.uncompressedSize !== 0 || entry.crc32 !== 0) return fail('Directory entries must not contain file data.'); zip.readEntry(); return; }
        if (/\.(exe|msi|com|cmd|bat|ps1|psm1|psd1|vbs|vbe|scr|dll|lnk|url|sys|jar|hta|wsf|wsh|jse|pif|cpl|ocx|so|dylib)$/i.test(name)) return fail('This archive contains an executable. Installable mods must not run programs.');
        if (/\.zip$/i.test(name)) return fail('Select the installable mod ZIP, not an archive containing other ZIP files.');
        files++; unpackedBytes += entry.uncompressedSize;
        if (files > 100000 || unpackedBytes > 12 * 1024 ** 3 || entry.uncompressedSize > 4 * 1024 ** 3 || entry.uncompressedSize > Math.max(entry.compressedSize, 1) * 2000) return fail('This ZIP exceeds the supported archive limits.');
        if (/^(vehicles|levels|lua|art|ui|settings)\//i.test(name)) modContent = true;
        zip.openReadStream(entry, (streamError, stream) => {
          if (streamError || !stream) return fail('The ZIP contains a damaged entry.');
          let checksum = 0, actualSize = 0, scanBytes = 0;
          const scan: Buffer[] = [], scanLimit = /\.lua$/i.test(name) ? 2 * 1024 ** 2 : 64;
          stream.on('data', (chunk: Buffer) => { actualSize += chunk.length; checksum = crc32(chunk, checksum); if (scanBytes < scanLimit) { const part = chunk.subarray(0, scanLimit - scanBytes); scan.push(Buffer.from(part)); scanBytes += part.length; } if (actualSize > entry.uncompressedSize) { stream.destroy(); fail('The ZIP entry size is invalid.'); } });
          stream.on('error', () => fail('The ZIP contains a damaged compressed file.'));
          stream.on('end', () => {
            if (done) return;
            if (actualSize !== entry.uncompressedSize || checksum >>> 0 !== entry.crc32 >>> 0) return fail('The ZIP checksum does not match.');
            const content = Buffer.concat(scan);
            if (executableContent(content)) return fail('This archive contains a disguised executable.');
            if (/\.lua$/i.test(name) && (entry.uncompressedSize > scanLimit || riskyLua(content.toString('utf8')))) return fail('This archive requires a security review before publication or installation.', 'ARCHIVE_QUARANTINED');
            zip.readEntry();
          });
        });
      });
      zip.on('end', () => {
        if (done) return;
        if (!files || !modContent) return fail('This ZIP does not contain a directly installable BeamNG mod.');
        done = true; resolve({ files, unpackedBytes });
      });
      zip.readEntry();
    });
  });
}
