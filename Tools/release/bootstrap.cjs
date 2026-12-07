'use strict';
// This loader is pinned by the native owner-selected bootstrap file. It imports
// only Node builtins until the complete independently installed closure is read.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { pathToFileURL } = require('node:url');
const fail = code => { throw Object.assign(new Error(code), { code }); };
const hash = /^[a-f0-9]{64}$/;
function exact(value, fields) { return value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field)); }
function contained(root,file) { const relative=path.relative(root,file);return relative===''||relative!=='..'&&!relative.startsWith('..'+path.sep)&&!path.isAbsolute(relative); }
function plain(file, directory = false) {
  if (typeof file !== 'string' || !path.isAbsolute(file) || path.resolve(file) !== file || fs.realpathSync(file) !== file || /[\u0000-\u001f]/.test(file)) fail('UNREAL_BOOTSTRAP_PATH');
  for (let current = file;; current = path.dirname(current)) { if (fs.lstatSync(current).isSymbolicLink()) fail('UNREAL_BOOTSTRAP_LINK'); if (path.dirname(current) === current) break; }
  const stat = fs.lstatSync(file);
  if (directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1) fail('UNREAL_BOOTSTRAP_FILE');
  return stat;
}
function privatePath(file, directory = false) {
  const stat = plain(file, directory);
  if (process.platform !== 'win32') { if (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0) fail('UNREAL_BOOTSTRAP_PERMISSIONS'); return; }
  const root = process.env.SystemRoot ?? process.env.WINDIR;
  if (!root || !/^[A-Za-z]:\\/.test(root) || process.env.SystemRoot && process.env.WINDIR && process.env.SystemRoot.toLowerCase() !== process.env.WINDIR.toLowerCase()) fail('UNREAL_BOOTSTRAP_OS');
  plain(root, true); const powershell = path.join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'); plain(powershell);
  const script = "$ErrorActionPreference='Stop';$r=ConvertFrom-Json ([Console]::In.ReadToEnd());$p=[IO.Path]::GetFullPath($r.path);if([IO.DriveInfo]::new([IO.Path]::GetPathRoot($p)).DriveType-eq[IO.DriveType]::Network){throw 'network'};$q=$p;while($q){$i=Get-Item -LiteralPath $q -Force;if(($i.Attributes-band[IO.FileAttributes]::ReparsePoint)-ne 0){throw 'reparse'};$q=[IO.Path]::GetDirectoryName($q)};$a=Get-Acl -LiteralPath $p;$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;if($a.GetOwner([Security.Principal.SecurityIdentifier]).Value-ne$sid.Value-or-not$a.AreAccessRulesProtected){throw 'owner'};$v=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));if($v.Count-ne 1-or$v[0].IdentityReference.Value-ne$sid.Value-or$v[0].AccessControlType-ne[Security.AccessControl.AccessControlType]::Allow-or$v[0].FileSystemRights-ne[Security.AccessControl.FileSystemRights]::FullControl){throw 'acl'};[Console]::Out.Write('private')";
  const result = spawnSync(powershell, ['-NoLogo','-NoProfile','-NonInteractive','-Command',script], { input: JSON.stringify({ path: file }), encoding:'utf8', timeout:15000, maxBuffer:16384, windowsHide:true, env:{ SystemRoot:root, WINDIR:root } });
  if (result.error || result.status !== 0 || result.stdout !== 'private') fail('UNREAL_BOOTSTRAP_PERMISSIONS');
}
function bytes(file, limit) {
  const stat = plain(file); if (stat.size < 1 || stat.size > limit) fail('UNREAL_BOOTSTRAP_SIZE');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0)), value = Buffer.alloc(stat.size);
  try { const before = fs.fstatSync(fd); if (before.ino !== stat.ino || before.dev !== stat.dev || before.size !== stat.size) fail('UNREAL_BOOTSTRAP_CHANGED');
    let offset = 0; while (offset < value.length) { const count = fs.readSync(fd,value,offset,value.length-offset,offset); if (!count) fail('UNREAL_BOOTSTRAP_CHANGED'); offset += count; }
    const after = fs.fstatSync(fd), retained = fs.lstatSync(file); if (after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || retained.dev !== before.dev || retained.ino !== before.ino) fail('UNREAL_BOOTSTRAP_CHANGED'); return value;
  } finally { fs.closeSync(fd); }
}
function digest(file, limit) {
  const stat = plain(file); if (stat.size < 0 || stat.size > limit) fail('UNREAL_BOOTSTRAP_SIZE');
  const fd = fs.openSync(file,fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0)), buffer = Buffer.alloc(1024*1024), state = crypto.createHash('sha256'); let offset = 0;
  try { const before = fs.fstatSync(fd); if (before.ino !== stat.ino || before.dev !== stat.dev || before.size !== stat.size) fail('UNREAL_BOOTSTRAP_CHANGED');
    for (;;) { const count = fs.readSync(fd,buffer,0,buffer.length,offset); if (!count) break; offset += count; if (offset > stat.size) fail('UNREAL_BOOTSTRAP_CHANGED'); state.update(buffer.subarray(0,count)); }
    const after = fs.fstatSync(fd), retained = fs.lstatSync(file); if (offset !== stat.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || retained.dev !== before.dev || retained.ino !== before.ino) fail('UNREAL_BOOTSTRAP_CHANGED'); return { sha256:state.digest('hex'), bytes:offset };
  } finally { buffer.fill(0); fs.closeSync(fd); }
}
function canonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' && Number.isSafeInteger(value) && !Object.is(value,-0)) return String(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && Object.getPrototypeOf(value) === Object.prototype) return '{' + Object.keys(value).sort().map(key => JSON.stringify(key)+':'+canonical(value[key])).join(',') + '}';
  fail('UNREAL_BOOTSTRAP_JSON');
}
function document(file,limit) { const raw = bytes(file,limit), text = new TextDecoder('utf-8',{fatal:true}).decode(raw), value = JSON.parse(text); if (canonical(value) !== text) fail('UNREAL_BOOTSTRAP_NONCANONICAL'); return { raw,value }; }
function armMacCustody() {
  if(process.platform!=='darwin')return ()=>{};
  const fd=process.env.KI_UNREALCLAUDE_CUSTODY_FD,parentText=process.env.KI_UNREALCLAUDE_CUSTODY_PARENT;
  if(fd!=='4'||!/^([1-9][0-9]{0,9})$/.test(parentText??'')||Number(parentText)>2147483647||Number(parentText)!==process.ppid||!fs.fstatSync(4).isFIFO())fail('UNREAL_BOOTSTRAP_CUSTODY');
  delete process.env.KI_UNREALCLAUDE_CUSTODY_FD;delete process.env.KI_UNREALCLAUDE_CUSTODY_PARENT;
  const terminate=()=>{process.stderr.write('UNREAL_BOOTSTRAP_CUSTODY_LOST\n');process.exit(1);};
  const stream=fs.createReadStream(null,{fd:4,autoClose:false});
  for(const event of ['data','end','error','close'])stream.on(event,terminate);
  const timer=setInterval(()=>{if(process.ppid!==Number(parentText))terminate();},250);timer.unref();
  process.once('exit',()=>{clearInterval(timer);stream.removeAllListeners();stream.destroy();});
  return ()=>{if(process.ppid!==Number(parentText)||stream.destroyed)terminate();};
}
function finish(code) {
  if(process.platform!=='darwin'){process.exitCode=code;return;}
  process.stdout.write('',()=>process.stderr.write('',()=>process.exit(code)));
}
async function main() {
  const assertCustody=armMacCustody();
  const argv = process.argv.slice(2);
  if (argv.length !== 4 || argv[0] !== '--lock-sha256' || !hash.test(argv[1]) || argv[2] !== '--configuration') fail('UNREAL_BOOTSTRAP_ARGUMENTS');
  const configurationFile = argv[3]; privatePath(path.dirname(configurationFile),true); privatePath(configurationFile);
  const configurationRead = document(configurationFile,16384), configuration = configurationRead.value;
  if (!exact(configuration,['schema','nodeExecutable','nodeSha256','guardExecutable','guardSha256','bootstrapFile','bootstrapSha256','bootstrapLockSha256','authorityDirectory','releaseDirectory','platform','architecture','unrealVersion']) ||
      configuration.schema !== 'ki.unrealclaude.bootstrap.v1' || !hash.test(configuration.nodeSha256) || !hash.test(configuration.guardSha256) || !hash.test(configuration.bootstrapSha256) ||
      configuration.bootstrapLockSha256 !== argv[1] || configuration.platform !== process.platform || configuration.architecture !== process.arch ||
      !/^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$/.test(configuration.unrealVersion)) fail('UNREAL_BOOTSTRAP_CONFIGURATION');
  for (const file of [configuration.nodeExecutable,configuration.guardExecutable,configuration.bootstrapFile]) { privatePath(path.dirname(file),true); privatePath(file); }
  privatePath(configuration.authorityDirectory,true); privatePath(configuration.releaseDirectory,true);
  const bootstrapDirectory=path.dirname(configuration.bootstrapFile);
  for(const trusted of [configuration.authorityDirectory,bootstrapDirectory])if(contained(configuration.releaseDirectory,trusted)||contained(trusted,configuration.releaseDirectory))fail('UNREAL_BOOTSTRAP_CUSTODY_SEPARATION');
  if(contained(configuration.authorityDirectory,bootstrapDirectory)||contained(bootstrapDirectory,configuration.authorityDirectory)||contained(bootstrapDirectory,configurationFile)||
      [configurationFile,configuration.nodeExecutable,configuration.guardExecutable].some(file=>contained(configuration.releaseDirectory,file)))fail('UNREAL_BOOTSTRAP_CUSTODY_SEPARATION');
  if (configuration.nodeExecutable !== fs.realpathSync(process.execPath) || configuration.bootstrapFile !== fs.realpathSync(__filename) ||
      digest(configuration.nodeExecutable,768*1024*1024).sha256 !== configuration.nodeSha256 || digest(configuration.guardExecutable,128*1024*1024).sha256 !== configuration.guardSha256 || digest(configuration.bootstrapFile,128*1024).sha256 !== configuration.bootstrapSha256) fail('UNREAL_BOOTSTRAP_PIN');
  if (Object.entries(process.env).some(([key,value]) => value && /^(?:NODE_OPTIONS|NODE_PATH|NODE_TLS_REJECT_UNAUTHORIZED|OPENSSL_CONF|OPENSSL_CONF_INCLUDE|OPENSSL_MODULES|OPENSSL_ENGINES|LD_.*|DYLD_.*|GLIBC_TUNABLES)$/i.test(key)) || process.execArgv.length) fail('UNREAL_BOOTSTRAP_INJECTION');
  const root = path.dirname(configuration.bootstrapFile), lockFile = path.join(root,'bootstrap-lock.json'); privatePath(lockFile);
  const read = document(lockFile,8*1024*1024); if (crypto.createHash('sha256').update(read.raw).digest('hex') !== argv[1]) fail('UNREAL_BOOTSTRAP_LOCK_PIN');
  const lock = read.value;
  if (!exact(lock,['schema','version','files']) || lock.schema !== 'ki.unrealclaude.bootstrap-lock.v1' || lock.version !== 1 || !Array.isArray(lock.files) || !lock.files.length || lock.files.length > 65536) fail('UNREAL_BOOTSTRAP_LOCK');
  const expected = new Set(); let total = 0;
  for (const [index,entry] of lock.files.entries()) {
    if (!exact(entry,['path','sha256','bytes','mode']) || typeof entry.path !== 'string' || entry.path.length > 1024 || /[\\:\u0000-\u001f]/.test(entry.path) ||
        entry.path.split('/').some(part => !part || part === '.' || part === '..') || entry.path === 'bootstrap-lock.json' || index && lock.files[index-1].path >= entry.path ||
        !hash.test(entry.sha256) || !Number.isSafeInteger(entry.bytes) || entry.bytes < 0 || entry.bytes > 128*1024*1024 || ![0o600,0o700].includes(entry.mode)) fail('UNREAL_BOOTSTRAP_LOCK');
    total += entry.bytes; if (total > 512*1024*1024) fail('UNREAL_BOOTSTRAP_SIZE');
    const file = path.join(root,entry.path); privatePath(file); const actual = digest(file,entry.bytes);
    if (actual.sha256 !== entry.sha256 || actual.bytes !== entry.bytes || process.platform !== 'win32' && (fs.lstatSync(file).mode & 0o777) !== entry.mode) fail('UNREAL_BOOTSTRAP_CLOSURE_PIN');
    expected.add(entry.path);
  }
  let found = 0;
  const walk = (directory,prefix) => { privatePath(directory,true); for (const entry of fs.readdirSync(directory,{withFileTypes:true})) {
    const relative = prefix+entry.name; if (relative === 'bootstrap-lock.json') continue;
    if (entry.isDirectory() && !entry.isSymbolicLink()) walk(path.join(directory,entry.name),relative+'/');
    else if (!entry.isFile() || entry.isSymbolicLink() || !expected.has(relative) || ++found > expected.size) fail('UNREAL_BOOTSTRAP_UNMANIFESTED_FILE');
  } }; walk(root,''); if (found !== expected.size || !expected.has('bootstrap-main.mjs') || !expected.has('bootstrap.cjs')) fail('UNREAL_BOOTSTRAP_CLOSURE');
  const { bootstrapLaunch } = await import(pathToFileURL(path.join(root,'bootstrap-main.mjs')).href);
  assertCustody();
  await bootstrapLaunch(Object.freeze(configuration),{configurationFile,configurationSha256:crypto.createHash('sha256').update(configurationRead.raw).digest('hex'),assertCustody});
}
main().then(()=>finish(process.exitCode??0),error=>{process.stderr.write(String(error?.code??'UNREAL_BOOTSTRAP_REFUSED')+'\n');finish(1);});
