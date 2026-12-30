#!/usr/bin/env node
// Run the test suite in an e2b cloud sandbox instead of on this machine.
//
//   node scripts/test-e2b.mjs              the whole suite
//   node scripts/test-e2b.mjs -k Backup    extra arguments go to unittest
//
// Needs the e2b CLI installed and signed in (`e2b auth login`), or E2B_API_KEY
// set. Only the tracked source files are uploaded; the tests make their own
// throwaway vaults. The sandbox is Linux, so the tests that need the macOS
// Keychain are skipped there — CI on macOS covers those.
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

async function loadSdk() {
  try { return await import('e2b'); } catch { /* not installed here: use the CLI's copy */ }
  const guesses = [];
  try {
    const cli = realpathSync(execFileSync('which', ['e2b'], { encoding: 'utf8' }).trim());
    guesses.push(join(dirname(cli), '..', 'node_modules', 'e2b'));
  } catch { /* e2b is not on PATH */ }
  const nvm = join(homedir(), '.nvm', 'versions', 'node');
  if (existsSync(nvm)) {
    for (const v of execFileSync('ls', [nvm], { encoding: 'utf8' }).split('\n').filter(Boolean)) {
      guesses.push(join(nvm, v, 'lib', 'node_modules', '@e2b', 'cli', 'node_modules', 'e2b'));
    }
  }
  for (const dir of guesses) {
    const pkg = join(dir, 'package.json');
    if (!existsSync(pkg)) continue;
    const meta = JSON.parse(readFileSync(pkg, 'utf8'));
    const entry = meta.exports?.['.']?.import?.default ?? meta.exports?.['.']?.import ?? meta.module ?? meta.main;
    return await import(pathToFileURL(join(dir, entry)).href);
  }
  throw new Error('The e2b SDK was not found. Install the CLI with `npm i -g @e2b/cli`.');
}

function apiKey() {
  if (process.env.E2B_API_KEY) return process.env.E2B_API_KEY;
  const cfg = join(homedir(), '.e2b', 'config.json');
  if (existsSync(cfg)) {
    const key = JSON.parse(readFileSync(cfg, 'utf8')).teamApiKey;
    if (key) return key;
  }
  throw new Error('Not signed in to e2b. Run `e2b auth login` or set E2B_API_KEY.');
}

const { Sandbox } = await loadSdk();
const files = execFileSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8' })
  .split('\0').filter((f) => f && existsSync(join(root, f)) && !f.startsWith('docs/'));
const tarball = execFileSync('tar', ['-czf', '-', '--no-xattrs', ...files], {
  cwd: root, maxBuffer: 256 * 1024 * 1024, env: { ...process.env, COPYFILE_DISABLE: '1' },
});

const sbx = await Sandbox.create({ apiKey: apiKey(), timeoutMs: 20 * 60 * 1000 });
console.log(`sandbox ${sbx.sandboxId}: uploading ${files.length} files (${Math.round(tarball.length / 1024)} KB)`);
const show = { onStdout: (d) => process.stdout.write(d), onStderr: (d) => process.stderr.write(d) };
let code = 1;
try {
  await sbx.files.write('/tmp/src.tgz', tarball.buffer.slice(tarball.byteOffset, tarball.byteOffset + tarball.byteLength));
  await sbx.commands.run(
    'export DEBIAN_FRONTEND=noninteractive; (command -v age && command -v git && command -v openssl) >/dev/null 2>&1 '
    + '|| (apt-get update -qq && apt-get install -y -qq age git openssl >/dev/null)',
    { user: 'root', timeoutMs: 5 * 60 * 1000, ...show });
  const extra = process.argv.slice(2).map((a) => `'${a.replace(/'/g, `'\\''`)}'`).join(' ');
  const run = await sbx.commands.run(
    'mkdir -p ~/envkeep && cd ~/envkeep && tar -xzf /tmp/src.tgz && age --version && python3 --version && '
    + 'python3 scripts/build.py --check && '
    + `python3 -W ignore::ResourceWarning -m unittest discover tests -v ${extra} 2>&1 | tail -n 200`
    + '; exit ${PIPESTATUS[0]}',
    { timeoutMs: 15 * 60 * 1000, ...show });
  code = run.exitCode;
} catch (e) {
  if (typeof e.exitCode === 'number') code = e.exitCode || 1;
  else console.error(String(e.message || e));
} finally {
  await sbx.kill();
}
console.log(code === 0 ? 'e2b: tests passed' : `e2b: tests failed (exit ${code})`);
process.exit(code);
