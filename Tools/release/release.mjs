import { constants, closeSync, existsSync, fsyncSync, lstatSync, openSync, renameSync, rmSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import { authorityFingerprint, canonicalRecord, provenanceFingerprint, signSdkReleaseProvenance, validateAuthority, validateAuthorityRoots, verifySdkReleaseProvenance } from '@kuykendall/constellation-protocol/authority';
import { assertNodeProtectedPath, loadNodeAuthoritySigner, writeNodeAuthorityDocument } from '@kuykendall/constellation-protocol/authority-node';
import { protectCreatedSdkRuntimePath } from './vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';
import { MAX_FILE_BYTES, MAX_MANIFEST_BYTES, MAX_PACKAGE_BYTES, MAX_PACKAGE_FILES, contained, createPrivateDirectory, createPrivateFile, digestFile, exact, hashPattern, nativeTarget, ordinary, readCanonical, refuse, relativePath, syncDirectory, walkFiles } from './files.mjs';
import { validateReleaseRootTransition } from './root-transition.mjs';
import { inspectUnrealClaudeRuntime } from './runtime.mjs';

export const RELEASE_REPOSITORY = 'seismicgear/UnrealClaude';
export const RELEASE_AUDIENCE = 'urn:ki:unrealclaude:release';
export const MANIFEST_NAME = 'release-manifest.json';
export const PROVENANCE_NAME = 'release-provenance.json';
const launchRoles = ['runtime', 'cliEntry', 'bridgeEntry', 'bridgeLauncher', 'bridgeRelay', 'transportEntry', 'confinementEntry'];
const admittedObjects = new WeakMap();
const decimal = value => typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= 18446744073709551615n;
const version = value => typeof value === 'string' && /^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$/.test(value);
const immutable = value => { if (value && typeof value === 'object') { for (const item of Object.values(value)) immutable(item); Object.freeze(value); } return value; };
function boundEntry(entry) {
  if (!exact(entry, ['path', 'sha256', 'byteLength', 'mode']) || !hashPattern.test(entry.sha256) || !Number.isSafeInteger(entry.byteLength) ||
      entry.byteLength < 0 || entry.byteLength > MAX_FILE_BYTES || ![0o600, 0o700].includes(entry.mode)) refuse('UNREAL_RELEASE_ENTRY');
  relativePath(entry.path); return entry;
}
export function validateReleaseManifest(value, expected) {
  if (!exact(value, ['schema', 'version', 'packageId', 'releaseVersion', 'releaseSequence', 'securityEpoch', 'source', 'target', 'transport', 'files', 'launch', 'archive']) ||
      value.schema !== 'ki.unrealclaude.release.v1' || value.version !== 1 || value.packageId !== 'UnrealClaude' || !version(value.releaseVersion) ||
      !decimal(value.releaseSequence) || !Number.isSafeInteger(value.securityEpoch) || value.securityEpoch < 1 ||
      !exact(value.source, ['repository', 'commit', 'tree']) || value.source.repository !== RELEASE_REPOSITORY ||
      !/^[a-f0-9]{40}$/.test(value.source.commit) || !/^[a-f0-9]{40}$/.test(value.source.tree) ||
      !exact(value.target, ['platform', 'architecture', 'unrealVersions']) || !['linux', 'win32', 'darwin'].includes(value.target.platform) ||
      !['x64', 'arm64'].includes(value.target.architecture) || !Array.isArray(value.target.unrealVersions) || !value.target.unrealVersions.length ||
      value.target.unrealVersions.length > 32 || value.target.unrealVersions.some((item, i) => !version(item) || i > 0 && value.target.unrealVersions[i - 1] >= item) ||
      !Array.isArray(value.files) || !value.files.length || value.files.length > MAX_PACKAGE_FILES ||
      !exact(value.launch, ['pluginDirectory', 'pluginDescriptor', 'nativeModules', 'dependencyLocks', ...launchRoles]) ||
      !exact(value.archive, ['path', 'sha256', 'byteLength', 'format']) || value.archive.path !== 'payload.tar.gz' || value.archive.format !== 'tar.gz' ||
      !hashPattern.test(value.archive.sha256) || !Number.isSafeInteger(value.archive.byteLength) || value.archive.byteLength < 1 || value.archive.byteLength > MAX_PACKAGE_BYTES)
    refuse('UNREAL_RELEASE_MANIFEST');
  if (!exact(value.transport,['schema','defaultGroup','highValueOrigins','upstreamProxyGroup']) || value.transport.schema !== 'ki.unrealclaude.native-transport.v1' ||
      value.transport.defaultGroup !== 'X25519MLKEM768' || !['X25519MLKEM768','SecP384r1MLKEM1024'].includes(value.transport.upstreamProxyGroup) ||
      !Array.isArray(value.transport.highValueOrigins) || value.transport.highValueOrigins.length > 128) refuse('UNREAL_RELEASE_TRANSPORT');
  for (const [index,origin] of value.transport.highValueOrigins.entries()) {
    if (typeof origin !== 'string' || origin.length > 2048 || index > 0 && value.transport.highValueOrigins[index-1] >= origin) refuse('UNREAL_RELEASE_TRANSPORT');
    let url; try { url = new URL(origin); } catch { refuse('UNREAL_RELEASE_TRANSPORT'); }
    if (url.protocol !== 'https:' || url.origin !== origin || url.username || url.password || url.hash) refuse('UNREAL_RELEASE_TRANSPORT');
  }
  let total = 0; const paths = new Set(), insensitive = new Set(),prefixes=new Map();
  for (const [index, entry] of value.files.entries()) {
    boundEntry(entry); if (index && value.files[index - 1].path >= entry.path || insensitive.has(entry.path.toLowerCase())) refuse('UNREAL_RELEASE_PATH_COLLISION');
    total += entry.byteLength; if (total > MAX_PACKAGE_BYTES) refuse('UNREAL_RELEASE_PACKAGE_SIZE');
    paths.add(entry.path); insensitive.add(entry.path.toLowerCase());
    let prefix='';for(const part of entry.path.split('/')){prefix+=(prefix?'/':'')+part;const old=prefixes.get(prefix.toLowerCase());if(old&&old!==prefix)refuse('UNREAL_RELEASE_PATH_COLLISION');prefixes.set(prefix.toLowerCase(),prefix);}
  }
  for (const file of paths) for (let parent = path.posix.dirname(file); parent !== '.'; parent = path.posix.dirname(parent))
    if (paths.has(parent) || insensitive.has(parent.toLowerCase())) refuse('UNREAL_RELEASE_PATH_COLLISION');
  const launch = value.launch;
  if (launch.pluginDirectory !== 'UnrealClaude' || launch.pluginDescriptor !== 'UnrealClaude/UnrealClaude.uplugin' || !paths.has(launch.pluginDescriptor) ||
      !paths.has('UnrealClaude/LICENSE') || !Array.isArray(launch.nativeModules) || !launch.nativeModules.length || launch.nativeModules.length > 128 ||
      !Array.isArray(launch.dependencyLocks) || !launch.dependencyLocks.length || launch.dependencyLocks.length > 32) refuse('UNREAL_RELEASE_LAUNCH');
  for (const role of launchRoles) {
    relativePath(launch[role]); if (!paths.has(launch[role])) refuse('UNREAL_RELEASE_LAUNCH');
    if (['runtime', 'cliEntry', 'confinementEntry'].includes(role) && value.files.find(file => file.path === launch[role]).mode !== 0o700) refuse('UNREAL_RELEASE_EXECUTABLE_MODE');
  }
  if(!paths.has(launch.confinementEntry+'.build.json'))refuse('UNREAL_RELEASE_NATIVE_BUILD_REQUIRED');
  const runtimeDirectory=path.posix.dirname(path.posix.dirname(launch.runtime));
  if(path.posix.basename(path.posix.dirname(launch.runtime))!=='bin'||path.posix.basename(launch.runtime)!==(value.target.platform==='win32'?'node.exe':'node')||
      !runtimeDirectory.startsWith('UnrealClaude/Resources/secure-runtime/')||!paths.has(runtimeDirectory+'/node-runtime.json')||!paths.has(runtimeDirectory+'/sdk-source-runtime.json'))refuse('UNREAL_RELEASE_RUNTIME_RECEIPT_REQUIRED');
  if (new Set(launchRoles.map(role => launch[role])).size !== launchRoles.length) refuse('UNREAL_RELEASE_ROLE_COLLISION');
  for (const [name, entries] of [['nativeModules', launch.nativeModules], ['dependencyLocks', launch.dependencyLocks]]) {
    for (const [i, entry] of entries.entries()) {
      relativePath(entry); if (!paths.has(entry) || i > 0 && entries[i - 1] >= entry) refuse('UNREAL_RELEASE_LAUNCH');
      if (name === 'nativeModules' && !entry.startsWith('UnrealClaude/Binaries/')) refuse('UNREAL_RELEASE_NATIVE_MODULE');
      if (name === 'dependencyLocks' && !/(?:^|\/)(?:package-lock\.json|Cargo\.lock)$/.test(entry)) refuse('UNREAL_RELEASE_DEPENDENCY_LOCK');
    }
  }
  if (expected && (!exact(expected, ['platform', 'architecture', 'unrealVersion']) || expected.platform !== value.target.platform || expected.architecture !== value.target.architecture ||
      !value.target.unrealVersions.includes(expected.unrealVersion))) refuse('UNREAL_RELEASE_TARGET_MISMATCH');
  return immutable(JSON.parse(canonicalRecord(value, MAX_MANIFEST_BYTES)));
}
export function inspectRelease(directory, expected, expanded = true) {
  directory = path.resolve(directory); ordinary(directory, true);
  const { value, bytes, sha256 } = readCanonical(path.join(directory, MANIFEST_NAME));
  const manifest = validateReleaseManifest(value, expected);
  const sidecar = readCanonical(path.join(directory, PROVENANCE_NAME)).value;
  if (!exact(sidecar, ['schema', 'envelope']) || sidecar.schema !== 'ki.unrealclaude.release-provenance.v1') refuse('UNREAL_RELEASE_SIGNATURES_REQUIRED');
  const claims = { manifestSha256: sha256, source: manifest.source,
    artifacts: [{ path: manifest.archive.path, sha256: manifest.archive.sha256, byteLength: manifest.archive.byteLength },
      ...manifest.files.map(file => ({ path: 'payload/' + file.path, sha256: file.sha256, byteLength: file.byteLength }))].sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0) };
  const runtime=expanded?inspectPayload(directory,manifest):null;
  return { directory, manifest, manifestBytes: bytes, claims, envelope: sidecar.envelope,runtime };
}
export function inspectPayload(directory, manifest) {
  const payload = path.join(directory, 'payload'); ordinary(payload, true);
  const names = walkFiles(payload);
  if (names.length !== manifest.files.length || names.some((name, index) => name !== manifest.files[index].path)) refuse('UNREAL_RELEASE_UNMANIFESTED_FILE');
  for (const entry of manifest.files) {
    const file = path.join(payload, entry.path), actual = digestFile(file, entry.byteLength);
    if (actual.sha256 !== entry.sha256 || actual.byteLength !== entry.byteLength || process.platform !== 'win32' && (lstatSync(file).mode & 0o777) !== entry.mode)
      refuse('UNREAL_RELEASE_ARTIFACT_MISMATCH');
  }
  for(const name of [manifest.launch.runtime,manifest.launch.cliEntry,manifest.launch.confinementEntry,...manifest.launch.nativeModules])nativeTarget(path.join(payload,name),manifest.target);
  inspectNativeBuild(payload,manifest);
  return inspectUnrealClaudeRuntime(path.dirname(path.dirname(path.join(payload,manifest.launch.runtime))),manifest.target);
}
function inspectNativeBuild(payload,manifest) {
  const receipt=readCanonical(path.join(payload,manifest.launch.confinementEntry+'.build.json')).value;
  const nativeDirectory='UnrealClaude/Resources/secure-runtime/native',guard=manifest.files.find(file=>file.path===manifest.launch.confinementEntry);
  if(!exact(receipt,['schema','source','target','configuration','generator','inputSha256','toolchain','openssl','guard','payloadGuardPath','signing'])||
      receipt.schema!=='ki.unrealclaude.native-build.v1'||receipt.configuration!=='Release'||receipt.generator!=='Ninja'||!hashPattern.test(receipt.inputSha256)||
      !exact(receipt.target,['platform','architecture'])||receipt.target.platform!==manifest.target.platform||receipt.target.architecture!==manifest.target.architecture||
      receipt.payloadGuardPath!==manifest.launch.confinementEntry||!exact(receipt.guard,['name','sha256','byteLength'])||receipt.guard.name!==path.posix.basename(manifest.launch.confinementEntry)||
      receipt.guard.name!==(manifest.target.platform==='win32'?'ki-unreal-confinement.exe':'ki-unreal-confinement')||
      receipt.guard.sha256!==guard.sha256||receipt.guard.byteLength!==guard.byteLength||
      !exact(receipt.source,['repository','directory','sha256','files'])||receipt.source.repository!==RELEASE_REPOSITORY||receipt.source.directory!==nativeDirectory||
      !hashPattern.test(receipt.source.sha256)||!Array.isArray(receipt.source.files)||!receipt.source.files.length||receipt.source.files.length>256||
      createHash('sha256').update(canonicalRecord(receipt.source.files,8*1024*1024)).digest('hex')!==receipt.source.sha256)refuse('UNREAL_RELEASE_NATIVE_BUILD');
  const sourceFiles=manifest.files.filter(file=>file.path.startsWith(nativeDirectory+'/'));
  if(sourceFiles.length!==receipt.source.files.length)refuse('UNREAL_RELEASE_NATIVE_SOURCE');
  let total=0;
  for(const [index,file] of receipt.source.files.entries()){
    if(!exact(file,['path','sha256','byteLength'])||!hashPattern.test(file.sha256)||!Number.isSafeInteger(file.byteLength)||file.byteLength<0||
        index>0&&receipt.source.files[index-1].path>=file.path)refuse('UNREAL_RELEASE_NATIVE_SOURCE');
    relativePath(file.path);total+=file.byteLength;
    if(total>64*1024*1024||sourceFiles[index].path!==nativeDirectory+'/'+file.path||sourceFiles[index].sha256!==file.sha256||sourceFiles[index].byteLength!==file.byteLength)refuse('UNREAL_RELEASE_NATIVE_SOURCE');
  }
  if(receipt.source.files.find(file=>file.path==='vendor/nlohmann/json.hpp')?.sha256!=='aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63'||
      receipt.source.files.find(file=>file.path==='vendor/nlohmann/LICENSE.MIT')?.sha256!=='46a65cffd1ea955132d95a8dd921640714a8d6b537d2e4e482d31145ae95b603')refuse('UNREAL_RELEASE_NATIVE_SOURCE');
  const toolchain=receipt.toolchain,platform=manifest.target.platform;
  const toolNames=['cmake','ninja','compiler','linker','archiver',...(platform==='win32'?['resourceCompiler']:['ranlib']),...(platform==='darwin'?['codesign']:[])];
  if(!exact(toolchain,['family','fileSha256','provenanceSha256','tools','compileCommandsSha256'])||!exact(toolchain.tools,toolNames)||
      ![toolchain.fileSha256,toolchain.provenanceSha256,toolchain.compileCommandsSha256].every(value=>hashPattern.test(value))||
      !(platform==='win32'?['msvc','clang-cl']:platform==='darwin'?['apple-clang','clang']:['gcc','clang']).includes(toolchain.family))refuse('UNREAL_RELEASE_NATIVE_TOOLCHAIN');
  for(const tool of Object.values(toolchain.tools))if(!exact(tool,['sha256','byteLength'])||!hashPattern.test(tool.sha256)||!Number.isSafeInteger(tool.byteLength)||tool.byteLength<1||tool.byteLength>768*1024*1024)refuse('UNREAL_RELEASE_NATIVE_TOOLCHAIN');
  if(platform==='win32'){
    if(receipt.openssl!==null)refuse('UNREAL_RELEASE_NATIVE_CRYPTO');
  }else{
    const openssl=receipt.openssl;
    if(!exact(openssl,['version','cryptoArchiveSha256','sourceArchiveSha256','headersSha256'])||!/^\d+\.\d+\.\d+$/.test(openssl.version)||
        ![openssl.cryptoArchiveSha256,openssl.sourceArchiveSha256,openssl.headersSha256].every(value=>hashPattern.test(value)))refuse('UNREAL_RELEASE_NATIVE_CRYPTO');
    const [major,minor,patch]=openssl.version.split('.').map(Number);
    if(![major,minor,patch].every(Number.isSafeInteger)||!(major>3||major===3&&(minor>5||minor===5&&patch>=10)))refuse('UNREAL_RELEASE_NATIVE_CRYPTO');
  }
  if(platform==='darwin'){
    if(!exact(receipt.signing,['identity','options','entitlements','codesignSha256'])||receipt.signing.identity!=='ad-hoc'||!Array.isArray(receipt.signing.options)||
        receipt.signing.options.length!==1||receipt.signing.options[0]!=='runtime'||receipt.signing.entitlements!==null||receipt.signing.codesignSha256!==toolchain.tools.codesign.sha256)refuse('UNREAL_RELEASE_NATIVE_SIGNATURE');
  }else if(receipt.signing!==null)refuse('UNREAL_RELEASE_NATIVE_SIGNATURE');
}
function authorityPaths(directory) {
  directory = path.resolve(directory); assertNodeProtectedPath(directory, true);
  return { directory, pins: path.join(directory, 'pins.json'), roots:path.join(directory,'roots.json'), transitions:path.join(directory,'root-transitions'),
    database: path.join(directory, 'release-custody.sqlite'), heads: path.join(directory, 'authority-heads'), releases: path.join(directory,'release-heads') };
}
function authorityPins(files) {
  let pins=readCanonical(files.pins,MAX_MANIFEST_BYTES,true).value;
  validateAuthorityRoots(readCanonical(files.roots,MAX_MANIFEST_BYTES,true).value,pins.rootsSha256);
  if(pins.source!==null||pins.audience!==RELEASE_AUDIENCE||pins.issuer!=='https://github.com/seismicgear/UnrealClaude')refuse('UNREAL_RELEASE_AUTHORITY_SCOPE');
  assertNodeProtectedPath(files.transitions,true);
  const names=walkFiles(files.transitions,128);
  if(names.some(name=>!/^[1-9][0-9]{0,15}\.json$/.test(name)))refuse('UNREAL_RELEASE_ROOT_TRANSITION');
  names.sort((a,b)=>Number(a.slice(0,-5))-Number(b.slice(0,-5)));
  const transitions=[];
  for(const name of names){const record=readCanonical(path.join(files.transitions,name),MAX_MANIFEST_BYTES,true).value,previousPins=pins;
    const next=validateReleaseRootTransition(record,pins);
    if(name!==next.authority.policy.rootEpoch+'.json')refuse('UNREAL_RELEASE_ROOT_TRANSITION');
    transitions.push({record,previousPins});pins=next.pins;
  }
  return {pins,transitions};
}
function openStore(directory, initialize = false) {
  const files = authorityPaths(directory);
  if (!existsSync(files.database)) {
    if (!initialize) refuse('UNREAL_RELEASE_CUSTODY_UNINITIALIZED');
    createPrivateFile(files.database, Buffer.alloc(0));
  }
  assertNodeProtectedPath(files.database);
  const db = new DatabaseSync(files.database);
  db.exec('PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF;');
  if (initialize) db.exec('CREATE TABLE IF NOT EXISTS authority (singleton INTEGER PRIMARY KEY CHECK(singleton=1), state TEXT NOT NULL); CREATE TABLE IF NOT EXISTS release_floor (target TEXT PRIMARY KEY, security_epoch INTEGER NOT NULL, sequence TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, envelope_sha256 TEXT NOT NULL, policy TEXT NOT NULL); CREATE TABLE IF NOT EXISTS issuance (identity TEXT PRIMARY KEY, envelope TEXT NOT NULL);');
  return { db, files };
}
function currentAuthority(db, files) {
  const {pins}=authorityPins(files);
  const row = db.prepare('SELECT state FROM authority WHERE singleton=1').get(); if (!row) refuse('UNREAL_RELEASE_AUTHORITY_REQUIRED');
  const authority = JSON.parse(row.state); validateAuthority(authority, { pins, allowRetired: true, allowExpired: true });
  assertNodeProtectedPath(files.heads, true);
  const heads = walkFiles(files.heads, 4096); let latest = null;
  for (const file of heads) {
    if (!/^[1-9][0-9]{0,15}\.json$/.test(file)) refuse('UNREAL_RELEASE_HEAD');
    const head = readCanonical(path.join(files.heads, file), MAX_MANIFEST_BYTES, true).value;
    if (!exact(head, ['schema', 'trustEpoch', 'policySha256', 'authoritySha256']) || head.schema !== 'ki.unrealclaude.authority-head.v1' ||
        String(head.trustEpoch) + '.json' !== file || !hashPattern.test(head.policySha256) || !hashPattern.test(head.authoritySha256)) refuse('UNREAL_RELEASE_HEAD');
    if (!latest || head.trustEpoch > latest.trustEpoch) latest = head;
  }
  if (!latest || latest.trustEpoch !== authority.policy.trustEpoch || latest.policySha256 !== authorityFingerprint(authority.policy) || latest.authoritySha256 !== authorityFingerprint(authority))
    refuse('UNREAL_RELEASE_CUSTODY_RESTORE_REQUIRED');
  return { authority, pins };
}
function releaseKey(manifest) { return `${manifest.target.platform}-${manifest.target.architecture}`; }
function verifyAgainstStore(db, files, publication, advance = true, verifiedProof = null) {
  const trusted = currentAuthority(db, files), key = releaseKey(publication.manifest);
  const previous = db.prepare('SELECT security_epoch,sequence,manifest_sha256,envelope_sha256,policy FROM release_floor WHERE target=?').get(key);
  const manifest = publication.manifest;
  const releaseHeads = path.join(files.releases,key); let external = null;
  assertNodeProtectedPath(files.releases,true);
  if (existsSync(releaseHeads)) {
    assertNodeProtectedPath(releaseHeads,true);
    for (const file of walkFiles(releaseHeads,4096)) {
      const head = readCanonical(path.join(releaseHeads,file),MAX_MANIFEST_BYTES,true).value;
      if (!exact(head,['schema','target','securityEpoch','sequence','manifestSha256']) || head.schema !== 'ki.unrealclaude.release-head.v1' || head.target !== key ||
          !decimal(head.sequence) || file !== head.sequence+'.json' || !hashPattern.test(head.manifestSha256) || !Number.isSafeInteger(head.securityEpoch) || head.securityEpoch < 1)
        refuse('UNREAL_RELEASE_HEAD');
      if (!external || BigInt(head.sequence)>BigInt(external.sequence)) external=head;
    }
  } else if (advance) createPrivateDirectory(releaseHeads);
  if (external && (manifest.securityEpoch < external.securityEpoch || BigInt(manifest.releaseSequence) < BigInt(external.sequence) ||
      manifest.releaseSequence === external.sequence && publication.claims.manifestSha256 !== external.manifestSha256)) refuse('UNREAL_RELEASE_ROLLBACK');
  if (previous && (manifest.securityEpoch < previous.security_epoch || BigInt(manifest.releaseSequence) < BigInt(previous.sequence) ||
      manifest.releaseSequence === previous.sequence && publication.claims.manifestSha256 !== previous.manifest_sha256)) refuse('UNREAL_RELEASE_ROLLBACK');
  let verified;
  if (verifiedProof) {
    const current=validateAuthority(trusted.authority,{pins:trusted.pins}),statement=publication.envelope.statement;
    if(authorityFingerprint(current.policy)!==verifiedProof.policySha256||statement.authority.policySha256!==verifiedProof.policySha256||
        statement.authority.certificateSha256!==current.certificateSha256||statement.authority.rootsSha256!==trusted.pins.rootsSha256||
        Math.floor(Date.now()/1000)>=statement.expiresAt)refuse('UNREAL_RELEASE_AUTHORITY_CHANGED');
    verified={policy:current.policy,envelopeSha256:verifiedProof.envelopeSha256};
  } else verified = verifySdkReleaseProvenance(publication.envelope, { ...trusted, expected: publication.claims });
  if (advance) writeNodeAuthorityDocument(path.join(releaseHeads,manifest.releaseSequence+'.json'), { schema:'ki.unrealclaude.release-head.v1',target:key,
    securityEpoch:manifest.securityEpoch,sequence:manifest.releaseSequence,manifestSha256:publication.claims.manifestSha256 });
  if (advance) db.prepare('INSERT INTO release_floor(target,security_epoch,sequence,manifest_sha256,envelope_sha256,policy) VALUES(?,?,?,?,?,?) ON CONFLICT(target) DO UPDATE SET security_epoch=excluded.security_epoch,sequence=excluded.sequence,manifest_sha256=excluded.manifest_sha256,envelope_sha256=excluded.envelope_sha256,policy=excluded.policy')
    .run(key, manifest.securityEpoch, manifest.releaseSequence, publication.claims.manifestSha256, verified.envelopeSha256, canonicalRecord(verified.policy));
  return { trusted, verified };
}
/** The protected authority store and release floor are selected independently of the candidate. */
export function admitUnrealClaudeRelease({ directory, authorityDirectory, expected, expanded = true }) {
  if(!exact(expected,['platform','architecture','unrealVersion']))refuse('UNREAL_RELEASE_TARGET_REQUIRED');
  directory = path.resolve(directory); authorityDirectory = path.resolve(authorityDirectory);
  if (contained(directory, authorityDirectory) || contained(authorityDirectory, directory)) refuse('UNREAL_RELEASE_CUSTODY_SEPARATION');
  const publication = inspectRelease(directory, expected, expanded), { db, files } = openStore(authorityDirectory);
  try {
    db.exec('BEGIN IMMEDIATE'); const { verified } = verifyAgainstStore(db, files, publication); db.exec('COMMIT');
    const result = immutable({ schema: 'ki.unrealclaude.admission.v1', directory, authorityDirectory, expected: { ...expected }, manifest: publication.manifest,
      manifestSha256: publication.claims.manifestSha256, envelopeSha256: verified.envelopeSha256, policySha256: authorityFingerprint(verified.policy), expanded,runtime:publication.runtime });
    admittedObjects.set(result, publication); return result;
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; } finally { db.close(); }
}
export function recheckUnrealClaudeRelease(admission) {
  const publication = admittedObjects.get(admission); if (!publication) refuse('UNREAL_RELEASE_ADMISSION_REQUIRED');
  const { db, files } = openStore(admission.authorityDirectory);
  try {
    db.exec('BEGIN IMMEDIATE'); const { verified } = verifyAgainstStore(db, files, publication, false, admission);
    if (verified.envelopeSha256 !== admission.envelopeSha256 || authorityFingerprint(verified.policy) !== admission.policySha256) refuse('UNREAL_RELEASE_AUTHORITY_CHANGED');
    db.exec('COMMIT');
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; } finally { db.close(); }
}
/** Rehash only a named admitted executable/entry before each actual child launch. */
export function checkReleaseExecutable(admission,absolutePath) {
  if(!admittedObjects.has(admission)||!admission.expanded)refuse('UNREAL_RELEASE_ADMISSION_REQUIRED');
  recheckUnrealClaudeRelease(admission);
  const payload=path.join(admission.directory,'payload'),relative=path.relative(payload,absolutePath).split(path.sep).join('/');
  const names=[...launchRoles.map(role=>admission.manifest.launch[role]),...admission.manifest.launch.nativeModules];
  if(path.resolve(absolutePath)!==absolutePath||!names.includes(relative))refuse('UNREAL_RELEASE_EXECUTABLE');
  const entry=admission.manifest.files.find(file=>file.path===relative),actual=digestFile(absolutePath,entry.byteLength);
  if(actual.sha256!==entry.sha256||actual.byteLength!==entry.byteLength||process.platform!=='win32'&&(lstatSync(absolutePath).mode&0o777)!==entry.mode)refuse('UNREAL_RELEASE_ARTIFACT_MISMATCH');
  return Object.freeze({path:absolutePath,sha256:entry.sha256,size:entry.byteLength});
}
export function resolveAdmittedLaunch(admission) {
  if (!admittedObjects.has(admission) || !admission.expanded) refuse('UNREAL_RELEASE_ADMISSION_REQUIRED');
  if(admission.manifest.target.platform!==process.platform||admission.manifest.target.architecture!==process.arch)refuse('UNREAL_RELEASE_TARGET_MISMATCH');
  recheckUnrealClaudeRelease(admission); const payload = path.join(admission.directory, 'payload'), launch = admission.manifest.launch;
  return immutable({ ...Object.fromEntries(launchRoles.map(role => [role, path.join(payload, launch[role])])), pluginDirectory: path.join(payload, launch.pluginDirectory),
    pluginDescriptor: path.join(payload, launch.pluginDescriptor), nativeModules: launch.nativeModules.map(file => path.join(payload, file)),
    dependencyLocks: launch.dependencyLocks.map(file => path.join(payload, file)) });
}
/** Owner operation. Public roots are admitted against an independently supplied pin. */
export function initializeReleaseAuthority({ directory, pinsFile, rootsFile, rootsSha256, authorityFile }) {
  const files = authorityPaths(directory), pins = readCanonical(path.resolve(pinsFile), MAX_MANIFEST_BYTES, true).value;
  const roots = readCanonical(path.resolve(rootsFile), MAX_MANIFEST_BYTES, true).value;
  if (pins.rootsSha256 !== rootsSha256 || pins.audience !== RELEASE_AUDIENCE || pins.issuer !== 'https://github.com/seismicgear/UnrealClaude' || pins.source !== null) refuse('UNREAL_RELEASE_AUTHORITY_SCOPE');
  validateAuthorityRoots(roots, rootsSha256);
  writeNodeAuthorityDocument(files.pins, pins);
  writeNodeAuthorityDocument(files.roots,roots);
  if (!existsSync(files.transitions)) createPrivateDirectory(files.transitions);
  if (!existsSync(files.heads)) createPrivateDirectory(files.heads);
  if (!existsSync(files.releases)) createPrivateDirectory(files.releases);
  const { db } = openStore(directory, true); db.close();
  return installReleaseAuthority({ directory, authorityFile });
}
/** Journals the authenticated policy head before SQL; restore must replay this exact head. */
export function installReleaseAuthority({ directory, authorityFile }) {
  const { db, files } = openStore(directory), next = readCanonical(path.resolve(authorityFile), MAX_MANIFEST_BYTES, true).value;
  try {
    db.exec('BEGIN IMMEDIATE'); const {pins}=authorityPins(files);
    const previousRow = db.prepare('SELECT state FROM authority WHERE singleton=1').get(), previous = previousRow ? JSON.parse(previousRow.state) : null;
    validateAuthority(next, { pins, previousPolicy: previous?.policy, allowRetired: true, allowExpired: true });
    const retained = walkFiles(files.heads, 4096).map(file => readCanonical(path.join(files.heads, file), MAX_MANIFEST_BYTES, true).value);
    if (retained.some(head => head.trustEpoch > next.policy.trustEpoch || head.trustEpoch === next.policy.trustEpoch && head.authoritySha256 !== authorityFingerprint(next)))
      refuse('UNREAL_RELEASE_AUTHORITY_ROLLBACK');
    writeNodeAuthorityDocument(path.join(files.heads, next.policy.trustEpoch + '.json'), { schema: 'ki.unrealclaude.authority-head.v1', trustEpoch: next.policy.trustEpoch,
      policySha256: authorityFingerprint(next.policy), authoritySha256: authorityFingerprint(next) });
    db.prepare('INSERT INTO authority(singleton,state) VALUES(1,?) ON CONFLICT(singleton) DO UPDATE SET state=excluded.state').run(canonicalRecord(next)); db.exec('COMMIT');
    return { policySha256: authorityFingerprint(next.policy), trustEpoch: next.policy.trustEpoch, retired: next.policy.retired };
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; } finally { db.close(); }
}
export function installReleaseRootTransition({directory,transitionFile,expectedTransitionSha256}) {
  if(!hashPattern.test(expectedTransitionSha256))refuse('UNREAL_RELEASE_ROOT_APPROVAL_PIN');
  const read=readCanonical(path.resolve(transitionFile),MAX_MANIFEST_BYTES,true),record=read.value;
  if(read.sha256!==expectedTransitionSha256)refuse('UNREAL_RELEASE_ROOT_APPROVAL_PIN');
  const {db,files}=openStore(directory);
  try{
    db.exec('BEGIN IMMEDIATE');const current=authorityPins(files),previousRow=db.prepare('SELECT state FROM authority WHERE singleton=1').get();
    if(!previousRow)refuse('UNREAL_RELEASE_AUTHORITY_REQUIRED');const previous=JSON.parse(previousRow.state);
    const replay=current.transitions.find(item=>authorityFingerprint(item.record,MAX_MANIFEST_BYTES)===expectedTransitionSha256);
    const accepted=validateReleaseRootTransition(record,replay?replay.previousPins:current.pins);
    if(replay&&current.transitions.at(-1)!==replay)refuse('UNREAL_RELEASE_ROOT_ROLLBACK');
    if(authorityFingerprint(previous)!==authorityFingerprint(record.previousAuthority)&&authorityFingerprint(previous)!==authorityFingerprint(record.nextAuthority))refuse('UNREAL_RELEASE_ROOT_PREDECESSOR');
    const next=accepted.authority;
    writeNodeAuthorityDocument(path.join(files.transitions,next.policy.rootEpoch+'.json'),record,{maximumBytes:MAX_MANIFEST_BYTES});
    writeNodeAuthorityDocument(path.join(files.heads,next.policy.trustEpoch+'.json'),{schema:'ki.unrealclaude.authority-head.v1',trustEpoch:next.policy.trustEpoch,
      policySha256:authorityFingerprint(next.policy),authoritySha256:authorityFingerprint(next)});
    db.prepare('UPDATE authority SET state=? WHERE singleton=1').run(canonicalRecord(next));db.exec('COMMIT');
    return {transitionSha256:expectedTransitionSha256,rootEpoch:next.policy.rootEpoch,trustEpoch:next.policy.trustEpoch};
  }catch(error){try{db.exec('ROLLBACK');}catch{}throw error;}finally{db.close();}
}
export async function signUnrealClaudeRelease({ directory, authorityDirectory, keyFile, unlockFile, expected }) {
  directory = path.resolve(directory); authorityDirectory = path.resolve(authorityDirectory);
  for (const file of [authorityDirectory, path.resolve(keyFile), path.resolve(unlockFile)]) if (contained(directory, file)) refuse('UNREAL_RELEASE_CUSTODY_SEPARATION');
  const manifestRead = readCanonical(path.join(directory, MANIFEST_NAME)), manifest = validateReleaseManifest(manifestRead.value, expected);
  const priorSidecar = existsSync(path.join(directory,PROVENANCE_NAME)) ? readCanonical(path.join(directory,PROVENANCE_NAME)) : null;
  if (priorSidecar && priorSidecar.value?.envelope?.statement?.claims?.manifestSha256 !== manifestRead.sha256) refuse('UNREAL_RELEASE_IMMUTABLE_CONFLICT');
  inspectPayload(directory, manifest);
  const archive = digestFile(path.join(directory, manifest.archive.path), MAX_PACKAGE_BYTES);
  if (archive.sha256 !== manifest.archive.sha256 || archive.byteLength !== manifest.archive.byteLength) refuse('UNREAL_RELEASE_ARCHIVE_MISMATCH');
  const claims = { manifestSha256: manifestRead.sha256, source: manifest.source,
    artifacts: [{ path: manifest.archive.path, ...archive }, ...manifest.files.map(file => ({ path: 'payload/' + file.path, sha256: file.sha256, byteLength: file.byteLength }))].sort((a,b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0) };
  const { db, files } = openStore(authorityDirectory);
  try {
    const trusted = currentAuthority(db, files), { grant } = validateAuthority(trusted.authority, { pins: trusted.pins });
    const identity = `${manifestRead.sha256}:${authorityFingerprint(trusted.authority.policy)}`;
    const retained = db.prepare('SELECT envelope FROM issuance WHERE identity=?').get(identity);
    const signer = retained ? null : await loadNodeAuthoritySigner({ ...trusted, keyFile: path.resolve(keyFile), unlockFile: path.resolve(unlockFile) });
    let envelope = retained ? JSON.parse(retained.envelope) : await signSdkReleaseProvenance(claims, { ...trusted, signer, issuedAt: Math.floor(Date.now()/1000), expiresAt: grant.expiresAt });
    db.exec('BEGIN IMMEDIATE');
    verifyAgainstStore(db, files, { directory, manifest, claims, envelope });
    db.prepare('INSERT OR IGNORE INTO issuance(identity,envelope) VALUES(?,?)').run(identity, canonicalRecord(envelope, MAX_MANIFEST_BYTES));
    envelope = JSON.parse(db.prepare('SELECT envelope FROM issuance WHERE identity=?').get(identity).envelope);
    verifyAgainstStore(db, files, { directory, manifest, claims, envelope }); db.exec('COMMIT');
    db.exec('BEGIN IMMEDIATE'); verifyAgainstStore(db,files,{directory,manifest,claims,envelope});
    const file = path.join(directory, PROVENANCE_NAME), bytes = Buffer.from(canonicalRecord({ schema: 'ki.unrealclaude.release-provenance.v1', envelope }, MAX_MANIFEST_BYTES));
    const nextHash=createHash('sha256').update(bytes).digest('hex');
    if (existsSync(file) && readCanonical(file).sha256 === nextHash) { db.exec('COMMIT'); return { manifestSha256:manifestRead.sha256,envelopeSha256:provenanceFingerprint(envelope),releaseSequence:manifest.releaseSequence }; }
    if (priorSidecar ? !existsSync(file) || readCanonical(file).sha256 !== priorSidecar.sha256 : existsSync(file)) refuse('UNREAL_RELEASE_CONCURRENT_PUBLICATION');
    const temporary=path.join(directory,'.provenance-'+randomUUID()+'.json');
    try { createPrivateFile(temporary,bytes); renameSync(temporary,file); syncDirectory(directory); }
    finally { if (existsSync(temporary)) rmSync(temporary,{force:true}); }
    db.exec('COMMIT');
    return { manifestSha256: manifestRead.sha256, envelopeSha256: provenanceFingerprint(envelope), releaseSequence: manifest.releaseSequence };
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; } finally { db.close(); }
}
