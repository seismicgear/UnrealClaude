import { chmodSync, closeSync, constants, createReadStream, createWriteStream, existsSync, fsyncSync, lstatSync, openSync, renameSync, rmSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { createGunzip, createGzip } from 'node:zlib';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import path from 'node:path';
import tar from 'tar-stream';
import { canonicalRecord } from '@kuykendall/constellation-protocol/authority';
import { assertNodeProtectedPath } from '@kuykendall/constellation-protocol/authority-node';
import { protectCreatedSdkRuntimePath } from './vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';
import { admitUnrealClaudeRelease, inspectPayload, MANIFEST_NAME, PROVENANCE_NAME, recheckUnrealClaudeRelease, validateReleaseManifest } from './release.mjs';
import { MAX_FILE_BYTES, MAX_MANIFEST_BYTES, MAX_PACKAGE_BYTES, contained, createPrivateDirectory, createPrivateFile, digestFile, ordinary, readBytes, refuse, relativePath, syncDirectory, walkFiles } from './files.mjs';

function parents(root, relative) {
  let current = root;
  for (const part of relative.split('/').slice(0,-1)) {
    current = path.join(current,part);
    if (!existsSync(current)) createPrivateDirectory(current); else assertNodeProtectedPath(current,true);
  }
}
function copyPinned(source,destination,expected) {
  assertNodeProtectedPath(path.dirname(destination),true);
  const fd = openSync(destination,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW??0),expected.mode??0o600);
  try {
    protectCreatedSdkRuntimePath(destination);
    const actual=digestFile(source,expected.byteLength,fd);
    if(actual.sha256!==expected.sha256||actual.byteLength!==expected.byteLength)refuse('UNREAL_RELEASE_ARTIFACT_MISMATCH');
    fsyncSync(fd);
  }finally{closeSync(fd);}
  syncDirectory(path.dirname(destination));
}
async function extractPinnedArchive(archive,payload,manifest) {
  const expected = new Map(manifest.files.map(file=>[file.path,file]));
  const seen = new Set(); let expandedBytes=0,entries=0;
  const extractor=tar.extract();
  extractor.on('entry',(header,stream,next)=>{
    const consume=async()=>{
      const name=relativePath(header.name),entry=expected.get(name);
      if(++entries>manifest.files.length||header.type!=='file'||!entry||seen.has(name)||header.size!==entry.byteLength||header.mode!==entry.mode||
          header.linkname||header.uid!==0||header.gid!==0||header.pax&&Object.entries(header.pax).some(([key,value])=>
            key==='path'?value!==name:key==='size'?String(entry.byteLength)!==value:true))refuse('UNREAL_RELEASE_ARCHIVE_ENTRY');
      seen.add(name);parents(payload,name);
      const file=path.join(payload,name),fd=openSync(file,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW??0),entry.mode);
      protectCreatedSdkRuntimePath(file);const hash=createHash('sha256');let bytes=0;
      const counter=new Transform({transform(chunk,encoding,done){bytes+=chunk.length;expandedBytes+=chunk.length;if(bytes>entry.byteLength||expandedBytes>MAX_PACKAGE_BYTES)return done(Object.assign(new Error('UNREAL_RELEASE_ARCHIVE_SIZE'),{code:'UNREAL_RELEASE_ARCHIVE_SIZE'}));hash.update(chunk);done(null,chunk);}});
      try{await pipeline(stream,counter,createWriteStream(file,{fd,autoClose:false}));if(bytes!==entry.byteLength||hash.digest('hex')!==entry.sha256)refuse('UNREAL_RELEASE_ARCHIVE_DIGEST');fsyncSync(fd);}
      finally{closeSync(fd);}
      if(process.platform!=='win32')chmodSync(file,entry.mode);syncDirectory(path.dirname(file));
    };
    consume().then(()=>next(),error=>extractor.destroy(error));
  });
  let tarBytes=0;
  const ceiling=manifest.files.reduce((total,file)=>total+Math.ceil(file.byteLength/512)*512+4096,10240);
  const bound=new Transform({transform(chunk,encoding,done){tarBytes+=chunk.length;if(tarBytes>ceiling)return done(Object.assign(new Error('UNREAL_RELEASE_ARCHIVE_SIZE'),{code:'UNREAL_RELEASE_ARCHIVE_SIZE'}));done(null,chunk);}});
  await pipeline(createReadStream(archive,{flags:constants.O_RDONLY|(constants.O_NOFOLLOW??0)}),createGunzip(),bound,extractor);
  if(seen.size!==manifest.files.length)refuse('UNREAL_RELEASE_ARCHIVE_INCOMPLETE');
}
/** A signed archive is copied and rehashed into a private generation before the maintained parser sees it. */
export async function installUnrealClaudeRelease({directory,authorityDirectory,expected,installationDirectory}) {
  directory=path.resolve(directory);installationDirectory=path.resolve(installationDirectory);assertNodeProtectedPath(installationDirectory,true);
  if(contained(directory,installationDirectory)||contained(installationDirectory,directory)||contained(installationDirectory,path.resolve(authorityDirectory)))refuse('UNREAL_RELEASE_INSTALL_SEPARATION');
  const admission=admitUnrealClaudeRelease({directory,authorityDirectory,expected,expanded:false});
  const destination=path.join(installationDirectory,admission.manifestSha256);
  if(existsSync(destination))return admitUnrealClaudeRelease({directory:destination,authorityDirectory,expected});
  const stage=createPrivateDirectory(path.join(installationDirectory,'.install-'+randomUUID()));let committed=false;
  try{
    createPrivateDirectory(path.join(stage,'payload'));
    const manifestBytes=readBytes(path.join(directory,MANIFEST_NAME)),proofBytes=readBytes(path.join(directory,PROVENANCE_NAME));
    if(createHash('sha256').update(manifestBytes).digest('hex')!==admission.manifestSha256)refuse('UNREAL_RELEASE_CHANGED');
    createPrivateFile(path.join(stage,MANIFEST_NAME),manifestBytes);createPrivateFile(path.join(stage,PROVENANCE_NAME),proofBytes);
    copyPinned(path.join(directory,admission.manifest.archive.path),path.join(stage,'payload.tar.gz'),admission.manifest.archive);
    const stagedProof=admitUnrealClaudeRelease({directory:stage,authorityDirectory,expected,expanded:false});
    if(stagedProof.envelopeSha256!==admission.envelopeSha256)refuse('UNREAL_RELEASE_CHANGED');
    await extractPinnedArchive(path.join(stage,'payload.tar.gz'),path.join(stage,'payload'),admission.manifest);
    inspectPayload(stage,admission.manifest);recheckUnrealClaudeRelease(admission);
    syncDirectory(path.join(stage,'payload'));syncDirectory(stage);
    try{renameSync(stage,destination);committed=true;}catch(error){if(!existsSync(destination))throw error;}
    syncDirectory(installationDirectory);return admitUnrealClaudeRelease({directory:destination,authorityDirectory,expected});
  }finally{if(!committed&&existsSync(stage))rmSync(stage,{recursive:true,force:true});}
}
/** Packaging does not execute plugin, CLI, compiler, scripts or archived code. */
export async function prepareUnrealClaudeRelease({payloadDirectory,outputDirectory,metadata}) {
  payloadDirectory=path.resolve(payloadDirectory);outputDirectory=path.resolve(outputDirectory);ordinary(payloadDirectory,true);
  if(contained(payloadDirectory,outputDirectory)||contained(outputDirectory,payloadDirectory))refuse('UNREAL_RELEASE_PACKAGE_SEPARATION');
  createPrivateDirectory(outputDirectory);const payload=createPrivateDirectory(path.join(outputDirectory,'payload'));
  const executable=new Set([metadata.launch.runtime,metadata.launch.cliEntry,metadata.launch.confinementEntry]);
  const files=[];
  for(const name of walkFiles(payloadDirectory)){
    const source=path.join(payloadDirectory,name),entry={path:name,...digestFile(source),mode:executable.has(name)?0o700:0o600};
    files.push(entry);parents(payload,name);copyPinned(source,path.join(payload,name),entry);
  }
  const archivePath=path.join(outputDirectory,'payload.tar.gz'),pack=tar.pack();
  const output=createWriteStream(archivePath,{flags:'wx',mode:0o600});
  const transfer=pipeline(pack,createGzip({level:6}),output);
  try{
    for(const entry of files)await new Promise((resolve,reject)=>{
      const stream=pack.entry({name:entry.path,size:entry.byteLength,type:'file',mode:entry.mode,uid:0,gid:0,mtime:new Date(0),uname:'',gname:''},error=>error?reject(error):resolve());
      const source=createReadStream(path.join(payload,entry.path),{flags:constants.O_RDONLY|(constants.O_NOFOLLOW??0)});
      source.on('error',reject);stream.on('error',reject);source.pipe(stream);
    });
    pack.finalize();await transfer;
  }catch(error){pack.destroy(error);await transfer.catch(()=>{});throw error;}
  protectCreatedSdkRuntimePath(archivePath);
  const archive={path:'payload.tar.gz',...digestFile(archivePath,MAX_PACKAGE_BYTES),format:'tar.gz'};
  const manifest=validateReleaseManifest({...metadata,schema:'ki.unrealclaude.release.v1',version:1,packageId:'UnrealClaude',files,archive});
  inspectPayload(outputDirectory,manifest);
  createPrivateFile(path.join(outputDirectory,MANIFEST_NAME),Buffer.from(canonicalRecord(manifest,MAX_MANIFEST_BYTES)));
  return {directory:outputDirectory,manifestSha256:createHash('sha256').update(Buffer.from(canonicalRecord(manifest,MAX_MANIFEST_BYTES))).digest('hex'),files:files.length};
}
