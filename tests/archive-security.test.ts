import { afterEach, expect, it } from 'vitest';
import path from 'node:path';
import { validateArchive } from '../server/archive';
import { archivePath } from '../shared/archive-policy';
import { temporary, cleanup, zipFile } from './fixtures';

let folder: string | undefined;
afterEach(async () => { if (folder) await cleanup(folder); folder = undefined; });

it.each(['../outside.lua', '/absolute.lua', 'C:/outside.lua', '\\\\server\\share\\file', 'vehicles/CON.txt', 'vehicles/con .txt', 'vehicles/NUL', 'vehicles/LPT¹.txt', 'vehicles/name. /file', 'vehicles/file:stream', 'vehicles/trailing.', 'vehicles/trailing ', 'vehicles/a/../b', 'vehicles//empty', 'vehicles/control\u0000'])('rejects dangerous Windows archive path %s', name => {
  expect(() => archivePath(name)).toThrowError(expect.objectContaining({ code: 'UNSAFE_ZIP' }));
});

it.each(['vehicles/car/run.ps1', 'ui/plugin.hta', 'lua/payload.dll', 'art/shortcut.url', 'vehicles/car/helper.exe'])('rejects executable entry %s before installing', async name => {
  folder = await temporary(); const file = path.join(folder, 'mod.zip');
  await zipFile(file, { [name]: 'payload' });
  await expect(validateArchive(file)).rejects.toMatchObject({ code: 'UNSAFE_ZIP' });
});

it.each([Buffer.concat([Buffer.from('MZ'), Buffer.alloc(100)]), Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0, 0])])('rejects disguised native executables with safe extensions', async content => {
  folder = await temporary(); const file = path.join(folder, 'mod.zip');
  await zipFile(file, { 'vehicles/car/data.bin': content });
  await expect(validateArchive(file)).rejects.toMatchObject({ code: 'UNSAFE_ZIP' });
});

it.each(['os.execute("program")', 'io.popen("program")', 'package.loadlib("payload", "main")', 'ffi.load("payload")'])('quarantines process-launching Lua %s', async content => {
  folder = await temporary(); const file = path.join(folder, 'mod.zip');
  await zipFile(file, { 'lua/ge/extensions/mod.lua': content });
  await expect(validateArchive(file)).rejects.toMatchObject({ code: 'ARCHIVE_QUARANTINED' });
});

it('accepts ordinary BeamNG Lua and UI JavaScript', async () => {
  folder = await temporary(); const file = path.join(folder, 'mod.zip');
  await zipFile(file, { 'lua/ge/extensions/mod.lua': 'local M = {}\nM.onUpdate = function(dt) return dt end\nreturn M', 'ui/modules/apps/test/app.js': 'angular.module("beamng.apps");' });
  expect(await validateArchive(file)).toMatchObject({ files: 2 });
});
