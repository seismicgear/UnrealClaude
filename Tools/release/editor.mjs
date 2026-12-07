import { spawn } from 'node:child_process';
import { lstatSync, opendirSync, realpathSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { admitUnrealClaudeRelease, recheckUnrealClaudeRelease, resolveAdmittedLaunch } from './release.mjs';
import { contained, digestFile, hashPattern, ordinary, readBytes, readCanonical, refuse } from './files.mjs';

function editorEngineDirectory(editorExecutable) {
  let current=path.dirname(editorExecutable);
  for(let depth=0;depth<32;depth++){
    const parent=path.dirname(current);
    if(path.basename(current).toLowerCase()==='binaries'&&path.basename(parent).toLowerCase()==='engine')return parent;
    if(parent===current)break;current=parent;
  }
  refuse('UNREAL_EDITOR_ENGINE_ROOT');
}

/** Mirrors descriptor discovery: recurse search roots, then stop below any plugin descriptor. */
function admitPluginDiscovery(engineDirectory,projectFile,admittedDescriptor) {
  const projectBytes=readBytes(projectFile,4*1024*1024),projectSha256=createHash('sha256').update(projectBytes).digest('hex');
  let project;
  try{project=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(projectBytes));}catch{refuse('UNREAL_EDITOR_PROJECT_JSON');}
  if(!project||Object.getPrototypeOf(project)!==Object.prototype||project.Enterprise!==undefined&&typeof project.Enterprise!=='boolean')refuse('UNREAL_EDITOR_PROJECT_JSON');
  const additional=project.AdditionalPluginDirectories??[];
  if(!Array.isArray(additional)||additional.length>128||additional.some(value=>typeof value!=='string'||!value.length||value.length>32768||/[\u0000-\u001f]/.test(value)))refuse('UNREAL_EDITOR_PLUGIN_ROOTS');
  const roots=new Set(),snapshots=new Map(),visited=new Set(),extensions=new Set();let directoryCount=0,entryCount=0;
  const root=directory=>{directory=path.resolve(directory);roots.add(directory);if(roots.size>512)refuse('UNREAL_EDITOR_PLUGIN_SCAN_LIMIT');};
  const remember=(directory,snapshot)=>{
    if(snapshots.has(directory)&&JSON.stringify(snapshots.get(directory))!==JSON.stringify(snapshot))refuse('UNREAL_EDITOR_PLUGIN_ROOT_CHANGED');
    snapshots.set(directory,snapshot);
  };
  const present=directory=>{
    const link=lstatSync(directory,{throwIfNoEntry:false});
    if(!link){remember(directory,null);return null;}
    let canonical,stat;
    try{canonical=realpathSync(directory);stat=statSync(directory);}catch(error){if(error.code==='ENOENT'){remember(directory,{dangling:true,ino:link.ino,dev:link.dev,mtimeMs:link.mtimeMs,ctimeMs:link.ctimeMs});return null;}throw error;}
    if(!stat.isDirectory())refuse('UNREAL_EDITOR_PLUGIN_ROOT');
    remember(directory,{canonical,ino:stat.ino,dev:stat.dev,mtimeMs:stat.mtimeMs,ctimeMs:stat.ctimeMs,linkIno:link.ino,linkDev:link.dev,linkMtimeMs:link.mtimeMs,linkCtimeMs:link.ctimeMs});
    return canonical;
  };
  const entries=directory=>{
    const reader=opendirSync(directory,{bufferSize:64}),values=[];
    try{for(;;){const entry=reader.readSync();if(!entry)break;if(++entryCount>65536||values.length>=4096)refuse('UNREAL_EDITOR_PLUGIN_SCAN_LIMIT');values.push(entry);}}finally{reader.closeSync();}
    return values;
  };
  const directoryEntry=(directory,entry)=>{
    if(entry.isDirectory())return true;
    if(!entry.isSymbolicLink())return false;
    try{return statSync(path.join(directory,entry.name)).isDirectory();}catch(error){if(error.code==='ENOENT')return false;throw error;}
  };
  const extensionRoots=(base,depth=0)=>{
    if(depth>8)refuse('UNREAL_EDITOR_PLUGIN_SCAN_LIMIT');
    root(path.join(base,'Plugins'));
    for(const section of ['Platforms','Restricted']){
      const container=path.join(base,section),canonical=present(container);
      if(!canonical||extensions.has(canonical))continue;extensions.add(canonical);
      if(extensions.size>256)refuse('UNREAL_EDITOR_PLUGIN_SCAN_LIMIT');
      for(const entry of entries(container))if(directoryEntry(container,entry))extensionRoots(path.join(container,entry.name),depth+1);
    }
  };
  const projectDirectory=path.dirname(projectFile);
  extensionRoots(engineDirectory);extensionRoots(projectDirectory);root(path.join(projectDirectory,'Mods'));
  if(project.Enterprise===true)extensionRoots(path.join(path.dirname(engineDirectory),'Enterprise'));
  for(const directory of additional){
    const normalized=directory.replace(/\\/g,'/');
    if(/^[A-Za-z]:[^/]/.test(normalized)||process.platform!=='win32'&&/^(?:[A-Za-z]:|\/\/)/.test(normalized))refuse('UNREAL_EDITOR_PLUGIN_ROOTS');
    root(path.resolve(projectDirectory,normalized));
  }
  const accepted=realpathSync(admittedDescriptor);
  const scan=(directory,depth=0)=>{
    if(depth>32)refuse('UNREAL_EDITOR_PLUGIN_SCAN_LIMIT');
    const canonical=present(directory);if(!canonical||visited.has(canonical))return;visited.add(canonical);
    if(++directoryCount>16384)refuse('UNREAL_EDITOR_PLUGIN_SCAN_LIMIT');
    const values=entries(directory);let foundDescriptor=false;
    for(const entry of values){
      if(!/\.uplugin$/i.test(entry.name)||directoryEntry(directory,entry))continue;
      const descriptor=path.join(directory,entry.name);
      let stat;try{stat=statSync(descriptor);}catch(error){if(error.code==='ENOENT')continue;throw error;}
      if(!stat.isFile())continue;foundDescriptor=true;
      if(entry.name.toLowerCase()==='unrealclaude.uplugin'&&realpathSync(descriptor)!==accepted)refuse('UNREAL_EDITOR_DUPLICATE_PLUGIN');
    }
    if(foundDescriptor)return;
    for(const entry of values)if(directoryEntry(directory,entry))scan(path.join(directory,entry.name),depth+1);
  };
  for(const directory of roots)scan(directory);
  return ()=>{
    if(digestFile(projectFile,4*1024*1024).sha256!==projectSha256)refuse('UNREAL_EDITOR_PROJECT_CHANGED');
    for(const [directory,previous] of snapshots){
      const link=lstatSync(directory,{throwIfNoEntry:false});
      if(!previous){if(link)refuse('UNREAL_EDITOR_PLUGIN_ROOT_CHANGED');continue;}
      if(!link)refuse('UNREAL_EDITOR_PLUGIN_ROOT_CHANGED');
      if(previous.dangling){
        if(link.ino!==previous.ino||link.dev!==previous.dev||link.mtimeMs!==previous.mtimeMs||link.ctimeMs!==previous.ctimeMs)refuse('UNREAL_EDITOR_PLUGIN_ROOT_CHANGED');
        try{realpathSync(directory);}catch(error){if(error.code==='ENOENT')continue;throw error;}refuse('UNREAL_EDITOR_PLUGIN_ROOT_CHANGED');
      }
      const stat=statSync(directory);
      if(realpathSync(directory)!==previous.canonical||!stat.isDirectory()||stat.ino!==previous.ino||stat.dev!==previous.dev||stat.mtimeMs!==previous.mtimeMs||stat.ctimeMs!==previous.ctimeMs||
          link.ino!==previous.linkIno||link.dev!==previous.linkDev||link.mtimeMs!==previous.linkMtimeMs||link.ctimeMs!==previous.linkCtimeMs)refuse('UNREAL_EDITOR_PLUGIN_ROOT_CHANGED');
    }
  };
}

/** The independently installed entry admits the plugin before starting Unreal Editor, including its first module load. */
export async function launchAdmittedEditor({configurationFile,projectFile,editorExecutable,editorSha256}) {
  configurationFile=path.resolve(configurationFile);projectFile=path.resolve(projectFile);editorExecutable=path.resolve(editorExecutable);
  const configurationRead=readCanonical(configurationFile,16384,true),configuration=configurationRead.value;
  if(configuration.schema!=='ki.unrealclaude.bootstrap.v1'||configuration.platform!==process.platform||configuration.architecture!==process.arch||!hashPattern.test(editorSha256))refuse('UNREAL_EDITOR_CONFIGURATION');
  ordinary(projectFile);ordinary(editorExecutable);
  if(path.extname(projectFile)!=='.uproject'||digestFile(editorExecutable).sha256!==editorSha256)refuse('UNREAL_EDITOR_PIN');
  if(contained(path.dirname(projectFile),configurationFile))refuse('UNREAL_EDITOR_CUSTODY_SEPARATION');
  const admission=admitUnrealClaudeRelease({directory:configuration.releaseDirectory,authorityDirectory:configuration.authorityDirectory,
    expected:{platform:configuration.platform,architecture:configuration.architecture,unrealVersion:configuration.unrealVersion}}),paths=resolveAdmittedLaunch(admission);
  // Keep the existing -PLUGIN route while refusing identity shadowing in every selected search root.
  const discoveryUnchanged=admitPluginDiscovery(editorEngineDirectory(editorExecutable),projectFile,paths.pluginDescriptor);
  const environment={...process.env,KI_UNREALCLAUDE_BOOTSTRAP_FILE:configurationFile};
  for(const name of Object.keys(environment))if(/^(?:NODE_OPTIONS|NODE_PATH|NODE_TLS_REJECT_UNAUTHORIZED|OPENSSL_CONF|OPENSSL_CONF_INCLUDE|OPENSSL_MODULES|OPENSSL_ENGINES|LD_.*|DYLD_.*|GLIBC_TUNABLES|UE_PLUGIN_SEARCH_PATH|UE_ADDITIONAL_PLUGIN_PATHS)$/i.test(name))delete environment[name];
  recheckUnrealClaudeRelease(admission);
  discoveryUnchanged();
  if(readCanonical(configurationFile,16384,true).sha256!==configurationRead.sha256||digestFile(editorExecutable).sha256!==editorSha256)refuse('UNREAL_EDITOR_PIN_CHANGED');
  return await new Promise((resolve,reject)=>{
    const child=spawn(editorExecutable,[projectFile,'-PLUGIN='+paths.pluginDescriptor],{cwd:path.dirname(projectFile),env:environment,shell:false,stdio:'inherit',windowsHide:false});
    const interrupt=()=>child.kill('SIGINT'),terminate=()=>child.kill('SIGTERM');process.on('SIGINT',interrupt);process.on('SIGTERM',terminate);
    const cleanup=()=>{process.off('SIGINT',interrupt);process.off('SIGTERM',terminate);};
    child.once('error',()=>{cleanup();reject(Object.assign(new Error('UNREAL_EDITOR_LAUNCH_FAILED'),{code:'UNREAL_EDITOR_LAUNCH_FAILED'}));});
    child.once('exit',(code,signal)=>{cleanup();process.exitCode=code??(signal==='SIGINT'?130:143);resolve({exitCode:process.exitCode,manifestSha256:admission.manifestSha256});});
  });
}
