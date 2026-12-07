import { closeSync, constants, existsSync, fsyncSync, lstatSync, openSync, readdirSync, realpathSync, rmSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalRecord } from '@kuykendall/constellation-protocol/authority';
import { assertNodeProtectedPath } from '@kuykendall/constellation-protocol/authority-node';
import { protectCreatedSdkRuntimePath } from './vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';
import { admitUnrealClaudeRelease, checkReleaseExecutable, resolveAdmittedLaunch } from './release.mjs';
import { contained, createPrivateDirectory, createPrivateFile, digestFile, hashPattern, readCanonical, refuse, relativePath, syncDirectory, walkFiles } from './files.mjs';

const source=path.dirname(fileURLToPath(import.meta.url));
const files=['archive.mjs','bootstrap.cjs','bootstrap-main.mjs','build.mjs','build-native.mjs','cli.mjs','custody.mjs','editor.mjs','files.mjs','prepare-bootstrap.mjs','release.mjs','root-transition.mjs','runtime.mjs','package.json','package-lock.json'];
/** Produces a separately installed verifier closure. Its returned lock pin must be provisioned through owner custody. */
export function prepareIndependentBootstrap({directory}) {
  directory=path.resolve(directory);
  if(contained(source,directory)||contained(directory,source)||existsSync(directory))refuse('UNREAL_BOOTSTRAP_DESTINATION');
  createPrivateDirectory(directory);let count=0,total=0;
  const copy=(from,to,relative)=>{
    const resolved=realpathSync(from);if(!contained(source,resolved))refuse('UNREAL_BOOTSTRAP_DEPENDENCY_ESCAPE');
    const stat=lstatSync(resolved);
    if(stat.isDirectory()){
      createPrivateDirectory(to);
      for(const item of readdirSync(resolved,{withFileTypes:true})){if(item.name==='.bin')continue;copy(path.join(resolved,item.name),path.join(to,item.name),relative+'/'+item.name);}
    }else{
      if(!stat.isFile()||stat.nlink!==1||++count>65536||(total+=stat.size)>512*1024*1024)refuse('UNREAL_BOOTSTRAP_DEPENDENCY_SIZE');
      relativePath(relative);const fd=openSync(to,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW??0),0o600);
      try{protectCreatedSdkRuntimePath(to);digestFile(resolved,128*1024*1024,fd);fsyncSync(fd);}finally{closeSync(fd);}syncDirectory(path.dirname(to));
    }
  };
  try{
    for(const file of files)copy(path.join(source,file),path.join(directory,file),file);
    copy(path.join(source,'vendor'),path.join(directory,'vendor'),'vendor');
    copy(path.join(source,'node_modules'),path.join(directory,'node_modules'),'node_modules');
    const inventory=walkFiles(directory,65536).map(name=>{const file=path.join(directory,name),measured=digestFile(file,128*1024*1024);return {path:name,sha256:measured.sha256,bytes:measured.byteLength,mode:0o600};});
    const bytes=Buffer.from(canonicalRecord({schema:'ki.unrealclaude.bootstrap-lock.v1',version:1,files:inventory},8*1024*1024));
    createPrivateFile(path.join(directory,'bootstrap-lock.json'),bytes);
    return {schema:'ki.unrealclaude.bootstrap-installation.v1',directory,bootstrapFile:path.join(directory,'bootstrap.cjs'),
      bootstrapSha256:digestFile(path.join(directory,'bootstrap.cjs')).sha256,bootstrapLockSha256:createHash('sha256').update(bytes).digest('hex'),files:inventory.length};
  }catch(error){rmSync(directory,{recursive:true,force:true});throw error;}
}
/** Writes only an explicitly selected new protected configuration; no root/key generation or archive self-trust. */
export function configureUnrealClaudeLauncher(input) {
  const configurationFile=path.resolve(input.configurationFile),bootstrapDirectory=path.resolve(input.bootstrapDirectory),releaseDirectory=path.resolve(input.releaseDirectory),authorityDirectory=path.resolve(input.authorityDirectory);
  for(const trusted of [bootstrapDirectory,authorityDirectory])if(contained(releaseDirectory,trusted)||contained(trusted,releaseDirectory))refuse('UNREAL_BOOTSTRAP_CUSTODY_SEPARATION');
  if(contained(authorityDirectory,bootstrapDirectory)||contained(bootstrapDirectory,authorityDirectory)||contained(bootstrapDirectory,configurationFile)||contained(releaseDirectory,configurationFile))refuse('UNREAL_BOOTSTRAP_CUSTODY_SEPARATION');
  for(const directory of [path.dirname(configurationFile),bootstrapDirectory,authorityDirectory,releaseDirectory])assertNodeProtectedPath(directory,true);
  const expected={platform:input.platform,architecture:input.architecture,unrealVersion:input.unrealVersion};
  if(expected.platform!==process.platform||expected.architecture!==process.arch)refuse('UNREAL_BOOTSTRAP_TARGET');
  const admission=admitUnrealClaudeRelease({directory:releaseDirectory,authorityDirectory,expected}),paths=resolveAdmittedLaunch(admission);
  const nodeExecutable=path.resolve(input.nodeExecutable),guardExecutable=path.resolve(input.guardExecutable);
  if([nodeExecutable,guardExecutable].some(file=>contained(releaseDirectory,file)))refuse('UNREAL_BOOTSTRAP_CUSTODY_SEPARATION');
  for(const file of [nodeExecutable,guardExecutable]){assertNodeProtectedPath(path.dirname(file),true);assertNodeProtectedPath(file);}
  const nodeSha256=digestFile(nodeExecutable,768*1024*1024).sha256,guardSha256=digestFile(guardExecutable,128*1024*1024).sha256;
  if(nodeSha256!==checkReleaseExecutable(admission,paths.runtime).sha256||guardSha256!==checkReleaseExecutable(admission,paths.confinementEntry).sha256)refuse('UNREAL_BOOTSTRAP_BINARY_MISMATCH');
  const bootstrapFile=path.join(bootstrapDirectory,'bootstrap.cjs'),bootstrapSha256=digestFile(bootstrapFile,128*1024).sha256;
  const lock=readCanonical(path.join(bootstrapDirectory,'bootstrap-lock.json'),8*1024*1024,true);
  if(!hashPattern.test(input.bootstrapLockSha256)||lock.sha256!==input.bootstrapLockSha256||!hashPattern.test(input.bootstrapSha256)||input.bootstrapSha256!==bootstrapSha256)refuse('UNREAL_BOOTSTRAP_INDEPENDENT_PIN');
  const configuration={schema:'ki.unrealclaude.bootstrap.v1',nodeExecutable,nodeSha256,guardExecutable,guardSha256,bootstrapFile,bootstrapSha256,
    bootstrapLockSha256:input.bootstrapLockSha256,authorityDirectory,releaseDirectory,...expected};
  const configurationBytes=Buffer.from(canonicalRecord(configuration,16384));
  if(configurationBytes.length>16384)refuse('UNREAL_BOOTSTRAP_CONFIGURATION_SIZE');
  createPrivateFile(configurationFile,configurationBytes);
  return {configurationFile,configurationSha256:digestFile(configurationFile).sha256};
}
