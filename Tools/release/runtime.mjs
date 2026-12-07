import { closeSync, constants, existsSync, fchmodSync, fsyncSync, openSync, rmSync, rmdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { canonicalRecord } from '@kuykendall/constellation-protocol/authority';
import { assertNodeProtectedPath } from '@kuykendall/constellation-protocol/authority-node';
import { admitSdkRuntimeArtifact,protectCreatedSdkRuntimePath,requireSdkRuntimeProvider,validateSdkRuntimeManifest } from './vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';
import { contained,createPrivateDirectory,createPrivateFile,digestFile,exact,hashPattern,nativeTarget,ordinary,readBytes,readCanonical,refuse,relativePath,syncDirectory,walkFiles } from './files.mjs';

const receiptName='node-runtime.json',sourceName='sdk-source-runtime.json',entitlementsName='node-entitlements.plist';
const jitEntitlements=Buffer.from('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>\n');
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const absolute=value=>{if(typeof value!=='string'||!path.isAbsolute(value)||path.resolve(value)!==value)refuse('UNREAL_RUNTIME_PATH');return value;};

/** Keeps the original SDK build manifest intact and records the signed derivative separately. */
export function inspectUnrealClaudeRuntime(directory,target) {
  directory=absolute(directory);ordinary(directory,true);
  const read=readCanonical(path.join(directory,receiptName)),receipt=read.value;
  if(!exact(receipt,['schema','version','target','nodeVersion','opensslVersion','executable','source','files','signing'])||
      receipt.schema!=='ki.unrealclaude.node-runtime.v1'||receipt.version!==1||!exact(receipt.target,['platform','architecture'])||
      receipt.target.platform!==target.platform||receipt.target.architecture!==target.architecture||
      receipt.executable!==(target.platform==='win32'?'bin/node.exe':'bin/node')||!exact(receipt.source,['path','sha256','byteLength'])||
      receipt.source.path!==sourceName||!hashPattern.test(receipt.source.sha256)||!Number.isSafeInteger(receipt.source.byteLength)||receipt.source.byteLength<1||receipt.source.byteLength>1024*1024||
      !Array.isArray(receipt.files)||receipt.files.length!==(target.platform==='darwin'?4:3))refuse('UNREAL_RUNTIME_RECEIPT');
  const sourceBytes=readBytes(path.join(directory,sourceName),1024*1024);
  if(sourceBytes.length!==receipt.source.byteLength||digest(sourceBytes)!==receipt.source.sha256)refuse('UNREAL_RUNTIME_SOURCE_PIN');
  let source;try{source=validateSdkRuntimeManifest(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(sourceBytes)));}catch{refuse('UNREAL_RUNTIME_SOURCE_MANIFEST');}
  if(source.platform!==target.platform||source.architecture!==target.architecture||receipt.nodeVersion!==source.nodeVersion||receipt.opensslVersion!==source.opensslVersion||receipt.executable!==source.executable)refuse('UNREAL_RUNTIME_SOURCE_IDENTITY');
  const required=[receipt.executable,'LICENSE-node.txt','LICENSE-openssl.txt',...(target.platform==='darwin'?[entitlementsName]:[])].sort();
  for(const [index,file] of receipt.files.entries()){
    if(!exact(file,['path','sha256','byteLength','mode'])||file.path!==required[index]||!hashPattern.test(file.sha256)||!Number.isSafeInteger(file.byteLength)||
        file.byteLength<1||file.byteLength>(file.path===receipt.executable?512*1024*1024:1024*1024)||file.mode!==(file.path===receipt.executable?0o700:0o600))refuse('UNREAL_RUNTIME_FILE');
    const actual=digestFile(path.join(directory,file.path),file.byteLength);
    if(actual.sha256!==file.sha256||actual.byteLength!==file.byteLength)refuse('UNREAL_RUNTIME_FILE_PIN');
    if(file.path==='LICENSE-node.txt'||file.path==='LICENSE-openssl.txt'){
      const original=source.files.find(entry=>entry.path===file.path);
      if(file.sha256!==original.sha256||file.byteLength!==original.bytes)refuse('UNREAL_RUNTIME_LICENSE_PIN');
    }
  }
  const expected=[receiptName,sourceName,...required].sort(),found=walkFiles(directory,8);
  if(found.length!==expected.length||found.some((value,index)=>value!==expected[index]))refuse('UNREAL_RUNTIME_CLOSURE');
  const original=source.files.find(file=>file.path===source.executable),node=receipt.files.find(file=>file.path===receipt.executable);
  if(target.platform==='darwin'){
    const signing=receipt.signing;
    if(!exact(signing,['identity','options','entitlements','entitlementsSha256','codesignSha256','sourceNodeSha256'])||signing.identity!=='ad-hoc'||
        !Array.isArray(signing.options)||signing.options.length!==1||signing.options[0]!=='runtime'||
        !exact(signing.entitlements,['com.apple.security.cs.allow-jit'])||signing.entitlements['com.apple.security.cs.allow-jit']!==true||
        signing.entitlementsSha256!==digest(jitEntitlements)||!hashPattern.test(signing.codesignSha256)||signing.sourceNodeSha256!==original.sha256||
        receipt.files.find(file=>file.path===entitlementsName).sha256!==signing.entitlementsSha256)refuse('UNREAL_RUNTIME_SIGNATURE');
  }else if(receipt.signing!==null||node.sha256!==original.sha256||node.byteLength!==original.bytes)refuse('UNREAL_RUNTIME_SOURCE_IDENTITY');
  nativeTarget(path.join(directory,receipt.executable),target);
  return Object.freeze({nodeVersion:receipt.nodeVersion,opensslVersion:receipt.opensslVersion,sha256:node.sha256,byteLength:node.byteLength,
    receiptSha256:read.sha256,sourceManifestSha256:receipt.source.sha256});
}

/** Produces task-owned payload/external copies; no source runtime, CLI, SDK code or issuer is changed. */
export function stageUnrealClaudeRuntime(input) {
  requireSdkRuntimeProvider();
  if(!exact(input,['schema','manifestFile','manifestSha256','stagingDirectory','payloadDirectory','payloadRuntimeDirectory','codesign'])||input.schema!=='ki.unrealclaude.runtime-stage-input.v1'||!hashPattern.test(input.manifestSha256))refuse('UNREAL_RUNTIME_STAGE_INPUT');
  const manifestFile=absolute(input.manifestFile),stagingDirectory=absolute(input.stagingDirectory),payloadDirectory=absolute(input.payloadDirectory),payloadRuntimeDirectory=relativePath(input.payloadRuntimeDirectory);
  const destination=path.join(payloadDirectory,payloadRuntimeDirectory),sourceDirectory=path.dirname(manifestFile);
  if(!payloadRuntimeDirectory.startsWith('UnrealClaude/Resources/secure-runtime/')||existsSync(stagingDirectory)||existsSync(destination))refuse('UNREAL_RUNTIME_DESTINATION');
  for(const pair of [[stagingDirectory,sourceDirectory],[destination,sourceDirectory],[stagingDirectory,payloadDirectory]])if(contained(pair[0],pair[1])||contained(pair[1],pair[0]))refuse('UNREAL_RUNTIME_DESTINATION');
  assertNodeProtectedPath(path.dirname(stagingDirectory),true);assertNodeProtectedPath(payloadDirectory,true);
  const admitted=admitSdkRuntimeArtifact({manifestFile,manifestSha256:input.manifestSha256,protectedInput:true}),manifest=admitted.manifest,target={platform:manifest.platform,architecture:manifest.architecture};
  const sourceBytes=readBytes(manifestFile,1024*1024);if(digest(sourceBytes)!==input.manifestSha256)refuse('UNREAL_RUNTIME_SOURCE_PIN');
  let codesign=null;
  if(process.platform==='darwin'){
    if(!exact(input.codesign,['path','sha256'])||absolute(input.codesign.path)!=='/usr/bin/codesign'||!hashPattern.test(input.codesign.sha256)||digestFile(input.codesign.path,128*1024*1024).sha256!==input.codesign.sha256)refuse('UNREAL_RUNTIME_CODESIGN_PIN');
    codesign=input.codesign;
  }else if(input.codesign!==null)refuse('UNREAL_RUNTIME_STAGE_INPUT');
  const createdParents=[];let createdStage=false,createdDestination=false,accepted=false;
  const copy=(from,to,sha256,byteLength,mode)=>{
    assertNodeProtectedPath(path.dirname(to),true);
    const fd=openSync(to,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW??0),mode);let complete=false;
    try{if(process.platform!=='win32')fchmodSync(fd,mode);protectCreatedSdkRuntimePath(to);const actual=digestFile(from,byteLength,fd);if(actual.sha256!==sha256||actual.byteLength!==byteLength)refuse('UNREAL_RUNTIME_COPY_PIN');fsyncSync(fd);syncDirectory(path.dirname(to));complete=true;}finally{closeSync(fd);if(!complete)rmSync(to,{force:true});}
  };
  try{
    createPrivateDirectory(stagingDirectory);createdStage=true;createPrivateDirectory(path.join(stagingDirectory,'bin'));
    for(const file of manifest.files)copy(path.join(sourceDirectory,file.path),path.join(stagingDirectory,file.path),file.sha256,file.bytes,file.mode);
    createPrivateFile(path.join(stagingDirectory,sourceName),sourceBytes);
    let signing=null;
    if(codesign){
      const entitlements=path.join(stagingDirectory,entitlementsName);createPrivateFile(entitlements,jitEntitlements);
      if(digestFile(codesign.path,128*1024*1024).sha256!==codesign.sha256)refuse('UNREAL_RUNTIME_CODESIGN_CHANGED');
      const result=spawnSync(codesign.path,['--force','--options','runtime','--sign','-','--timestamp=none','--entitlements',entitlements,path.join(stagingDirectory,manifest.executable)],
        {cwd:stagingDirectory,env:{PATH:'/usr/bin:/bin',TMPDIR:stagingDirectory,LC_ALL:'C'},stdio:'inherit',shell:false,timeout:60000});
      if(result.error||result.signal||result.status!==0)refuse('UNREAL_RUNTIME_SIGN_FAILED');
      const signedNode=path.join(stagingDirectory,manifest.executable),signedFd=openSync(signedNode,constants.O_RDWR|(constants.O_NOFOLLOW??0));
      try{fchmodSync(signedFd,0o700);fsyncSync(signedFd);}finally{closeSync(signedFd);}protectCreatedSdkRuntimePath(signedNode);syncDirectory(path.dirname(signedNode));
      signing={identity:'ad-hoc',options:['runtime'],entitlements:{'com.apple.security.cs.allow-jit':true},entitlementsSha256:digest(jitEntitlements),codesignSha256:codesign.sha256,
        sourceNodeSha256:manifest.files.find(file=>file.path===manifest.executable).sha256};
    }
    admitSdkRuntimeArtifact({manifestFile,manifestSha256:input.manifestSha256,protectedInput:true});
    const names=[...manifest.files.map(file=>file.path),...(codesign?[entitlementsName]:[])].sort();
    const files=names.map(relative=>({path:relative,...digestFile(path.join(stagingDirectory,relative),relative===manifest.executable?512*1024*1024:1024*1024),mode:relative===manifest.executable?0o700:0o600}));
    const receipt={schema:'ki.unrealclaude.node-runtime.v1',version:1,target,nodeVersion:manifest.nodeVersion,opensslVersion:manifest.opensslVersion,executable:manifest.executable,
      source:{path:sourceName,sha256:input.manifestSha256,byteLength:sourceBytes.length},files,signing};
    createPrivateFile(path.join(stagingDirectory,receiptName),Buffer.from(canonicalRecord(receipt)));
    const staged=inspectUnrealClaudeRuntime(stagingDirectory,target);
    let parent=payloadDirectory;
    for(const part of payloadRuntimeDirectory.split('/').slice(0,-1)){
      parent=path.join(parent,part);if(!existsSync(parent)){createPrivateDirectory(parent);createdParents.push(parent);}else assertNodeProtectedPath(parent,true);
    }
    createPrivateDirectory(destination);createdDestination=true;createPrivateDirectory(path.join(destination,'bin'));
    for(const relative of walkFiles(stagingDirectory,8)){
      const measured=digestFile(path.join(stagingDirectory,relative),relative===manifest.executable?512*1024*1024:1024*1024);
      copy(path.join(stagingDirectory,relative),path.join(destination,relative),measured.sha256,measured.byteLength,relative===manifest.executable?0o700:0o600);
    }
    const installed=inspectUnrealClaudeRuntime(destination,target);
    if(installed.sha256!==staged.sha256||installed.receiptSha256!==staged.receiptSha256)refuse('UNREAL_RUNTIME_COPY_PIN');
    accepted=true;
    return {schema:'ki.unrealclaude.runtime-staging.v1',nodeExecutable:path.join(stagingDirectory,manifest.executable),nodeSha256:staged.sha256,
      payloadRuntimePath:payloadRuntimeDirectory+'/'+manifest.executable,runtimeReceiptFile:path.join(stagingDirectory,receiptName),runtimeReceiptSha256:staged.receiptSha256,
      sourceManifestSha256:input.manifestSha256,nodeVersion:staged.nodeVersion,opensslVersion:staged.opensslVersion};
  }finally{
    if(!accepted){if(createdDestination)rmSync(destination,{recursive:true,force:true});if(createdStage)rmSync(stagingDirectory,{recursive:true,force:true});
      for(const directory of createdParents.reverse())try{rmdirSync(directory);}catch{}}
  }
}
