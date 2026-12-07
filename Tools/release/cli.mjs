import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ensureSdkRuntime } from './vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';

async function main(){
  if(!await ensureSdkRuntime({entry:fileURLToPath(import.meta.url)}))return;
  const [operation,flag,file,...extra]=process.argv.slice(2);
  if(operation==='directory-init'&&flag==='--directory'&&file&&path.isAbsolute(file)&&!extra.length){const result=(await import('./files.mjs')).initializePrivateDirectory({directory:file});process.stdout.write(JSON.stringify(result)+'\n');return;}
  if(!operation||flag!=='--input'||!file||!path.isAbsolute(file)||extra.length)throw Object.assign(new Error('UNREAL_RELEASE_ARGUMENTS'),{code:'UNREAL_RELEASE_ARGUMENTS'});
  const {readCanonical}=await import('./files.mjs');const input=readCanonical(path.resolve(file),4*1024*1024,true).value;let result;
  if(operation==='directory-init')result=(await import('./files.mjs')).initializePrivateDirectory(input);
  else if(operation.startsWith('issuer:'))result=await(await import('./custody.mjs')).releaseIssuerCommand(operation.slice(7),input);
  else if(operation==='pack')result=await(await import('./archive.mjs')).prepareUnrealClaudeRelease(input);
  else if(operation==='stage-runtime')result=(await import('./runtime.mjs')).stageUnrealClaudeRuntime(input);
  else if(operation==='install')result=await(await import('./archive.mjs')).installUnrealClaudeRelease(input);
  else if(operation==='sign')result=await(await import('./release.mjs')).signUnrealClaudeRelease(input);
  else if(operation==='admit')result=(await import('./release.mjs')).admitUnrealClaudeRelease(input);
  else if(operation==='authority-init')result=(await import('./release.mjs')).initializeReleaseAuthority(input);
  else if(operation==='authority-install')result=(await import('./release.mjs')).installReleaseAuthority(input);
  else if(operation==='root-approve')result=await(await import('./root-transition.mjs')).approveReleaseRootTransition(input);
  else if(operation==='root-assemble')result=(await import('./root-transition.mjs')).assembleReleaseRootTransition(input);
  else if(operation==='root-install')result=(await import('./release.mjs')).installReleaseRootTransition(input);
  else if(operation==='seal-bootstrap')result=(await import('./prepare-bootstrap.mjs')).prepareIndependentBootstrap(input);
  else if(operation==='configure-launcher')result=(await import('./prepare-bootstrap.mjs')).configureUnrealClaudeLauncher(input);
  else if(operation==='editor-launch')result=await(await import('./editor.mjs')).launchAdmittedEditor(input);
  else throw Object.assign(new Error('UNREAL_RELEASE_OPERATION'),{code:'UNREAL_RELEASE_OPERATION'});
  process.stdout.write(JSON.stringify(result)+'\n');
}
main().catch(error=>{process.stderr.write(String(error?.code??'UNREAL_RELEASE_REFUSED')+'\n');process.exitCode=1;});
