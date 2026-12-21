import { HubError } from './schema';

const reserved = /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/iu;
export function archivePath(input: string) {
  const name = input.replace(/\\/g, '/');
  const components = name.replace(/\/$/, '').split('/');
  if (input !== input.normalize('NFC') || !name || name.length > 1024 || name.startsWith('/') ||
      /[\x00-\x1f\x7f<>:"|?*]/u.test(name) || components.some(part =>
        !part || part === '.' || part === '..' || /[. ]$/u.test(part) || reserved.test(part.split('.')[0].replace(/[ .]+$/u, '')))) {
    throw new HubError('UNSAFE_ZIP', 'The ZIP contains a file path that is unsafe on Windows.');
  }
  return name;
}

export function executableContent(prefix: Uint8Array) {
  return prefix.length >= 64 && prefix[0] === 0x4d && prefix[1] === 0x5a ||
    prefix.length >= 4 && prefix[0] === 0x7f && prefix[1] === 0x45 && prefix[2] === 0x4c && prefix[3] === 0x46;
}

export function riskyLua(source: string) {
  return /\b(?:os\s*\.\s*execute|io\s*\.\s*popen|package\s*\.\s*loadlib|ffi\s*\.\s*(?:load|C\s*\.\s*(?:system|ShellExecute\w*|CreateProcess\w*)))\s*\(/i.test(source) ||
    /\b(?:powershell|pwsh)(?:\.exe)?\s+[^\r\n]{0,200}-(?:enc(?:odedcommand)?|executionpolicy)\b/i.test(source);
}
