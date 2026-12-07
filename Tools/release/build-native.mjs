import { closeSync, constants, existsSync, fchmodSync, fsyncSync, openSync, readFileSync, readSync, rmSync, rmdirSync, writeSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ensureSdkRuntime,requireSdkRuntimeProvider } from './vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';

const root=path.dirname(fileURLToPath(import.meta.url));
const source=path.resolve(root,'../../UnrealClaude/Resources/secure-runtime/native');
const name=process.platform==='win32'?'ki-unreal-confinement.exe':'ki-unreal-confinement';
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const headerSha='aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63';
const licenseSha='46a65cffd1ea955132d95a8dd921640714a8d6b537d2e4e482d31145ae95b603';

function run(executable,args,options) {
  const result=spawnSync(executable,args,{...options,stdio:'inherit',windowsHide:true,shell:false});
  if(result.error||result.signal||result.status!==0)throw Object.assign(new Error('UNREAL_NATIVE_BUILD_COMMAND_FAILED'),{code:'UNREAL_NATIVE_BUILD_COMMAND_FAILED'});
}

function scrubbedEnvironment(extra,temporaryDirectory) {
  const environment={};
  const allowed=new Set(['PATH','INCLUDE','LIB','LIBPATH','SDKROOT','DEVELOPER_DIR','MACOSX_DEPLOYMENT_TARGET','VCToolsInstallDir','VCINSTALLDIR','WindowsSdkDir','WindowsSDKVersion','UniversalCRTSdkDir','UCRTVersion']);
  for(const [key,value] of Object.entries(extra)){
    if(!allowed.has(key)||typeof value!=='string'||value.length>32768||/[\u0000\r\n]/.test(value))throw Object.assign(new Error('UNREAL_NATIVE_BUILD_ENVIRONMENT'),{code:'UNREAL_NATIVE_BUILD_ENVIRONMENT'});
    environment[key]=value;
  }
  for(const key of ['SystemRoot','WINDIR','HOME','USERPROFILE'])if(process.env[key])environment[key]=process.env[key];
  environment.TMP=temporaryDirectory;environment.TEMP=temporaryDirectory;environment.TMPDIR=temporaryDirectory;
  environment.LC_ALL='C';environment.LANG='C';environment.CMAKE_BUILD_PARALLEL_LEVEL='1';
  return environment;
}

/** Local source build and artifact intake only; this never issues or publishes a release. */
export async function buildNativeGuard(input) {
  requireSdkRuntimeProvider();
  const { canonicalRecord }=await import('@kuykendall/constellation-protocol/authority');
  const { assertNodeProtectedPath }=await import('@kuykendall/constellation-protocol/authority-node');
  const { protectCreatedSdkRuntimePath }=await import('./vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs');
  const { contained,createPrivateDirectory,createPrivateFile,digestFile,exact,hashPattern,nativeTarget,ordinary,refuse,relativePath,syncDirectory,walkFiles }=await import('./files.mjs');
  const absolute=value=>{if(typeof value!=='string'||!path.isAbsolute(value)||path.resolve(value)!==value)refuse('UNREAL_NATIVE_BUILD_PATH');return value;};
  const pinned=(value,maximum)=>{
    if(!exact(value,['path','sha256'])||!hashPattern.test(value.sha256))refuse('UNREAL_NATIVE_BUILD_PIN');
    const file=absolute(value.path),measured=digestFile(file,maximum);
    if(measured.sha256!==value.sha256)refuse('UNREAL_NATIVE_BUILD_PIN');
    return {path:file,sha256:measured.sha256,byteLength:measured.byteLength};
  };
  const inventory=(directory,maximumFiles,maximumBytes)=>{
    let total=0;
    return walkFiles(directory,maximumFiles).map(relative=>{const measured=digestFile(path.join(directory,relative),maximumBytes);total+=measured.byteLength;if(total>maximumBytes)refuse('UNREAL_NATIVE_BUILD_SOURCE_SIZE');return {path:relative,...measured};});
  };
  const inventoryBytes=files=>Buffer.from(canonicalRecord(files,8*1024*1024));
  if(!exact(input,['schema','sourceSha256','target','toolchain','openssl','buildDirectory','bootstrapStagingDirectory','payloadDirectory','payloadGuardPath','jobs'])||
      input.schema!=='ki.unrealclaude.native-build-input.v1'||!hashPattern.test(input.sourceSha256)||!exact(input.target,['platform','architecture'])||
      input.target.platform!==process.platform||input.target.architecture!==process.arch||!['linux','darwin','win32'].includes(process.platform)||
      !['x64','arm64'].includes(process.arch)||!Number.isSafeInteger(input.jobs)||input.jobs<1||input.jobs>8)refuse('UNREAL_NATIVE_BUILD_INPUT');
  const files=inventory(source,256,64*1024*1024),sourceBytes=inventoryBytes(files);
  if(sha(sourceBytes)!==input.sourceSha256||files.find(file=>file.path==='vendor/nlohmann/json.hpp')?.sha256!==headerSha||
      files.find(file=>file.path==='vendor/nlohmann/LICENSE.MIT')?.sha256!==licenseSha)refuse('UNREAL_NATIVE_BUILD_SOURCE_PIN');
  const sourceInfo=JSON.parse(readFileSync(path.join(source,'vendor/nlohmann/source.json'),'utf8'));
  if(sourceInfo.repository!=='nlohmann/json'||sourceInfo.version!=='3.12.0'||sourceInfo.commit!=='55f93686c01528224f448c19128836e7df245f72')refuse('UNREAL_NATIVE_BUILD_SOURCE_PIN');
  const toolchain=input.toolchain;
  if(!exact(toolchain,['family','file','provenance','tools','environment'])||!exact(toolchain.tools,['cmake','ninja','compiler','linker','archiver','ranlib','resourceCompiler','codesign'])||
      !toolchain.environment||Object.getPrototypeOf(toolchain.environment)!==Object.prototype||
      !(process.platform==='win32'?['msvc','clang-cl']:process.platform==='darwin'?['apple-clang','clang']:['gcc','clang']).includes(toolchain.family))refuse('UNREAL_NATIVE_BUILD_TOOLCHAIN');
  const toolchainFile=pinned(toolchain.file,1024*1024),toolchainProvenance=pinned(toolchain.provenance,8*1024*1024),tools={};
  for(const key of ['cmake','ninja','compiler','linker','archiver'])tools[key]=pinned(toolchain.tools[key],768*1024*1024);
  for(const key of ['ranlib','resourceCompiler','codesign']){
    const needed=key==='ranlib'?process.platform!=='win32':key==='resourceCompiler'?process.platform==='win32':process.platform==='darwin';
    if(needed)tools[key]=pinned(toolchain.tools[key],768*1024*1024);
    else if(toolchain.tools[key]!==null)refuse('UNREAL_NATIVE_BUILD_TOOLCHAIN');
  }
  let openssl=null,opensslHeaders=null;
  if(process.platform==='win32'){
    if(input.openssl!==null)refuse('UNREAL_NATIVE_BUILD_OPENSSL');
  }else{
    const value=input.openssl;
    if(!exact(value,['version','rootDirectory','includeDirectory','headersSha256','cryptoArchive','sourceArchive'])||!/^\d+\.\d+\.\d+$/.test(value.version)||!hashPattern.test(value.headersSha256))refuse('UNREAL_NATIVE_BUILD_OPENSSL');
    const rootDirectory=absolute(value.rootDirectory),includeDirectory=absolute(value.includeDirectory);ordinary(rootDirectory,true);ordinary(includeDirectory,true);
    if(!contained(rootDirectory,includeDirectory))refuse('UNREAL_NATIVE_BUILD_OPENSSL');
    const cryptoArchive=pinned(value.cryptoArchive,512*1024*1024),sourceArchive=pinned(value.sourceArchive,256*1024*1024);
    const archiveHeader=Buffer.alloc(8),archiveFd=openSync(cryptoArchive.path,constants.O_RDONLY|(constants.O_NOFOLLOW??0));
    try{if(!contained(rootDirectory,cryptoArchive.path)||readSync(archiveFd,archiveHeader,0,8,0)!==8||!archiveHeader.equals(Buffer.from('!<arch>\n')))refuse('UNREAL_NATIVE_BUILD_OPENSSL_STATIC');}finally{closeSync(archiveFd);}
    opensslHeaders=inventory(includeDirectory,4096,32*1024*1024);
    if(sha(inventoryBytes(opensslHeaders))!==value.headersSha256)refuse('UNREAL_NATIVE_BUILD_OPENSSL_PIN');
    const versionHeader=readFileSync(path.join(includeDirectory,'openssl/opensslv.h'),'utf8');
    const numbers=['MAJOR','MINOR','PATCH'].map(part=>Number(new RegExp('^\\s*#\\s*define\\s+OPENSSL_VERSION_'+part+'\\s+([0-9]+)\\s*$','m').exec(versionHeader)?.[1]));
    if(numbers.some(number=>!Number.isSafeInteger(number))||numbers.join('.')!==value.version||
        !(numbers[0]>3||numbers[0]===3&&(numbers[1]>5||numbers[1]===5&&numbers[2]>=10))||
        !/^\s*#\s*define\s+OPENSSL_VERSION_PRE_RELEASE\s+""\s*$/m.test(versionHeader))refuse('UNREAL_NATIVE_BUILD_OPENSSL_VERSION');
    openssl={version:value.version,rootDirectory,includeDirectory,headersSha256:value.headersSha256,cryptoArchive,sourceArchive};
  }
  const buildDirectory=absolute(input.buildDirectory),stagingDirectory=absolute(input.bootstrapStagingDirectory),payloadDirectory=absolute(input.payloadDirectory),payloadGuardPath=relativePath(input.payloadGuardPath);
  const payloadGuard=path.join(payloadDirectory,payloadGuardPath),payloadReceipt=payloadGuard+'.build.json';
  if(!payloadGuardPath.startsWith('UnrealClaude/Resources/secure-runtime/')||path.posix.basename(payloadGuardPath)!==name||contained(source,payloadGuard))refuse('UNREAL_NATIVE_BUILD_PAYLOAD_ROLE');
  for(const directory of [buildDirectory,stagingDirectory]){
    if(existsSync(directory)||contained(source,directory)||contained(directory,source)||contained(payloadDirectory,directory)||contained(directory,payloadDirectory))refuse('UNREAL_NATIVE_BUILD_DESTINATION');
    assertNodeProtectedPath(path.dirname(directory),true);
  }
  if(contained(buildDirectory,stagingDirectory)||contained(stagingDirectory,buildDirectory)||existsSync(payloadGuard)||existsSync(payloadReceipt))refuse('UNREAL_NATIVE_BUILD_DESTINATION');
  assertNodeProtectedPath(payloadDirectory,true);
  const createdPayloadDirectories=[];let createdBuild=false,createdStaging=false,accepted=false,publishedGuard=false,publishedReceipt=false;
  const unchanged=()=>{
    if(sha(inventoryBytes(inventory(source,256,64*1024*1024)))!==input.sourceSha256)refuse('UNREAL_NATIVE_BUILD_SOURCE_CHANGED');
    for(const pin of [...Object.values(tools),toolchainFile,toolchainProvenance])pinned({path:pin.path,sha256:pin.sha256},768*1024*1024);
    if(openssl){
      pinned({path:openssl.cryptoArchive.path,sha256:openssl.cryptoArchive.sha256},512*1024*1024);
      pinned({path:openssl.sourceArchive.path,sha256:openssl.sourceArchive.sha256},256*1024*1024);
      if(sha(inventoryBytes(inventory(openssl.includeDirectory,4096,32*1024*1024)))!==openssl.headersSha256)refuse('UNREAL_NATIVE_BUILD_OPENSSL_CHANGED');
    }
  };
  const copyGuard=(from,to,expected)=>{
    assertNodeProtectedPath(path.dirname(to),true);
    const fd=openSync(to,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW??0),0o700);
    let accepted=false;
    try{if(process.platform!=='win32')fchmodSync(fd,0o700);protectCreatedSdkRuntimePath(to);const actual=digestFile(from,128*1024*1024,fd);if(actual.sha256!==expected.sha256||actual.byteLength!==expected.byteLength)refuse('UNREAL_NATIVE_BUILD_ARTIFACT_CHANGED');fsyncSync(fd);syncDirectory(path.dirname(to));accepted=true;}finally{closeSync(fd);if(!accepted)rmSync(to,{force:true});}
  };
  const writePayloadReceipt=bytes=>{
    const fd=openSync(payloadReceipt,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW??0),0o600);let accepted=false;
    try{protectCreatedSdkRuntimePath(payloadReceipt);let offset=0;while(offset<bytes.length){const count=writeSync(fd,bytes,offset,bytes.length-offset);if(!count)refuse('UNREAL_NATIVE_BUILD_WRITE');offset+=count;}fsyncSync(fd);syncDirectory(path.dirname(payloadReceipt));accepted=true;}finally{closeSync(fd);if(!accepted)rmSync(payloadReceipt,{force:true});}
  };
  try{
    createPrivateDirectory(buildDirectory);createdBuild=true;
    const temporaryDirectory=createPrivateDirectory(path.join(buildDirectory,'temporary')),environment=scrubbedEnvironment(toolchain.environment,temporaryDirectory);
    const args=['-S',source,'-B',buildDirectory,'-G','Ninja','-DCMAKE_BUILD_TYPE:STRING=Release','-DCMAKE_TRY_COMPILE_TARGET_TYPE:STRING=STATIC_LIBRARY',
      '-DCMAKE_EXPORT_COMPILE_COMMANDS:BOOL=ON','-DCMAKE_CXX_COMPILER_LAUNCHER:STRING=','-DCMAKE_CXX_LINKER_LAUNCHER:STRING=',
      '-DCMAKE_TOOLCHAIN_FILE:FILEPATH='+toolchainFile.path,'-DCMAKE_MAKE_PROGRAM:FILEPATH='+tools.ninja.path,
      '-DCMAKE_CXX_COMPILER:FILEPATH='+tools.compiler.path,'-DCMAKE_LINKER:FILEPATH='+tools.linker.path,'-DCMAKE_AR:FILEPATH='+tools.archiver.path];
    if(tools.ranlib)args.push('-DCMAKE_RANLIB:FILEPATH='+tools.ranlib.path);
    if(tools.resourceCompiler)args.push('-DCMAKE_RC_COMPILER:FILEPATH='+tools.resourceCompiler.path);
    if(process.platform==='darwin')args.push('-DCMAKE_OSX_ARCHITECTURES:STRING='+(process.arch==='x64'?'x86_64':'arm64'));
    if(process.platform==='win32')args.push('-DCMAKE_MSVC_RUNTIME_LIBRARY:STRING=MultiThreaded');
    if(openssl)args.push('-DOPENSSL_USE_STATIC_LIBS:BOOL=TRUE','-DOPENSSL_ROOT_DIR:PATH='+openssl.rootDirectory,
      '-DOPENSSL_INCLUDE_DIR:PATH='+openssl.includeDirectory,'-DOPENSSL_CRYPTO_LIBRARY:FILEPATH='+openssl.cryptoArchive.path);
    unchanged();run(tools.cmake.path,args,{cwd:buildDirectory,env:environment,timeout:180000});
    const cache=readFileSync(path.join(buildDirectory,'CMakeCache.txt'),'utf8');
    const cacheValue=key=>new RegExp('^'+key+':[^=\\r\\n]*=(.*)$','m').exec(cache)?.[1].replace(/\r$/,'');
    const resolved={'CMAKE_CXX_COMPILER':tools.compiler.path,'CMAKE_MAKE_PROGRAM':tools.ninja.path,'CMAKE_LINKER':tools.linker.path,'CMAKE_AR':tools.archiver.path};
    if(tools.ranlib)resolved.CMAKE_RANLIB=tools.ranlib.path;
    if(tools.resourceCompiler)resolved.CMAKE_RC_COMPILER=tools.resourceCompiler.path;
    if(openssl){resolved.OPENSSL_INCLUDE_DIR=openssl.includeDirectory;resolved.OPENSSL_CRYPTO_LIBRARY=openssl.cryptoArchive.path;}
    for(const [key,file] of Object.entries(resolved))if(!cacheValue(key)||path.resolve(cacheValue(key))!==file)refuse('UNREAL_NATIVE_BUILD_RESOLVED_TOOLCHAIN');
    if(cacheValue('CMAKE_BUILD_TYPE')!=='Release'||cacheValue('CMAKE_GENERATOR')!=='Ninja')refuse('UNREAL_NATIVE_BUILD_CONFIGURATION');
    unchanged();run(tools.cmake.path,['--build',buildDirectory,'--config','Release','--target','ki-unreal-confinement','--parallel',String(input.jobs)],{cwd:buildDirectory,env:environment,timeout:900000});
    const installDirectory=createPrivateDirectory(path.join(buildDirectory,'installation'));
    unchanged();run(tools.cmake.path,['--install',buildDirectory,'--config','Release','--prefix',installDirectory],{cwd:buildDirectory,env:environment,timeout:120000});
    const artifact=path.join(installDirectory,'bin',name);digestFile(artifact,128*1024*1024);nativeTarget(artifact,input.target);
    let signing=null;
    if(process.platform==='darwin'){
      const args=['--force','--options','runtime','--sign','-','--timestamp=none',artifact];
      unchanged();run(tools.codesign.path,args,{cwd:buildDirectory,env:environment,timeout:60000});
      signing={identity:'ad-hoc',options:['runtime'],entitlements:null,codesignSha256:tools.codesign.sha256};
    }
    if(process.platform==='linux'){
      const elf=readFileSync(artifact),offset=Number(elf.readBigUInt64LE(32)),width=elf.readUInt16LE(54),count=elf.readUInt16LE(56);
      if(!Number.isSafeInteger(offset)||width<56||count<1||count>4096||offset+width*count>elf.length)refuse('UNREAL_NATIVE_BUILD_ELF');
      for(let i=0;i<count;i++)if(elf.readUInt32LE(offset+i*width)===3)refuse('UNREAL_NATIVE_BUILD_DYNAMIC_INTERPRETER');
    }
    unchanged();nativeTarget(artifact,input.target);
    const measured=digestFile(artifact,128*1024*1024),commands=digestFile(path.join(buildDirectory,'compile_commands.json'),8*1024*1024);
    const receipt={schema:'ki.unrealclaude.native-build.v1',source:{repository:'seismicgear/UnrealClaude',directory:'UnrealClaude/Resources/secure-runtime/native',sha256:input.sourceSha256,files},
      target:input.target,configuration:'Release',generator:'Ninja',inputSha256:sha(Buffer.from(canonicalRecord(input,4*1024*1024))),
      toolchain:{family:toolchain.family,fileSha256:toolchainFile.sha256,provenanceSha256:toolchainProvenance.sha256,
        tools:Object.fromEntries(Object.entries(tools).map(([key,value])=>[key,{sha256:value.sha256,byteLength:value.byteLength}])),compileCommandsSha256:commands.sha256},
      openssl:openssl?{version:openssl.version,cryptoArchiveSha256:openssl.cryptoArchive.sha256,sourceArchiveSha256:openssl.sourceArchive.sha256,headersSha256:openssl.headersSha256}:null,
      guard:{name,...measured},payloadGuardPath,signing};
    const receiptBytes=Buffer.from(canonicalRecord(receipt,8*1024*1024));
    createPrivateDirectory(stagingDirectory);createdStaging=true;
    const stagedGuard=path.join(stagingDirectory,name);copyGuard(artifact,stagedGuard,measured);
    createPrivateFile(path.join(stagingDirectory,'native-build-receipt.json'),receiptBytes);
    createPrivateFile(path.join(stagingDirectory,'native-source-closure.json'),sourceBytes);
    let parent=payloadDirectory;
    for(const part of payloadGuardPath.split('/').slice(0,-1)){
      parent=path.join(parent,part);
      if(!existsSync(parent)){createPrivateDirectory(parent);createdPayloadDirectories.push(parent);}else assertNodeProtectedPath(parent,true);
    }
    copyGuard(artifact,payloadGuard,measured);publishedGuard=true;
    writePayloadReceipt(receiptBytes);publishedReceipt=true;
    accepted=true;
    return {schema:'ki.unrealclaude.native-build-output.v1',guardExecutable:stagedGuard,guardSha256:measured.sha256,guardBytes:measured.byteLength,
      payloadGuardPath,payloadGuard,receiptFile:path.join(stagingDirectory,'native-build-receipt.json'),receiptSha256:sha(receiptBytes),sourceSha256:input.sourceSha256};
  }finally{
    if(!accepted){
      if(publishedReceipt)rmSync(payloadReceipt,{force:true});
      if(publishedGuard)rmSync(payloadGuard,{force:true});
      if(createdStaging)rmSync(stagingDirectory,{recursive:true,force:true});
      for(const directory of createdPayloadDirectories.reverse())try{rmdirSync(directory);}catch{}
    }
    if(createdBuild)rmSync(buildDirectory,{recursive:true,force:true});
  }
}

async function main() {
  if(!await ensureSdkRuntime({entry:fileURLToPath(import.meta.url)}))return;
  const [flag,inputFile,...extra]=process.argv.slice(2);
  if(flag!=='--input'||!inputFile||!path.isAbsolute(inputFile)||extra.length)throw Object.assign(new Error('UNREAL_NATIVE_BUILD_ARGUMENTS'),{code:'UNREAL_NATIVE_BUILD_ARGUMENTS'});
  const { readCanonical }=await import('./files.mjs');
  const result=await buildNativeGuard(readCanonical(inputFile,4*1024*1024,true).value);
  process.stdout.write(JSON.stringify(result)+'\n');
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))main().catch(error=>{process.stderr.write(String(error?.code??'UNREAL_NATIVE_BUILD_REFUSED')+'\n');process.exitCode=1;});
