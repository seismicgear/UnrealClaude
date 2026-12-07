import { realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { assertNodeProtectedPath } from '@kuykendall/constellation-protocol/authority-node';
import { requireSdkRuntimeProvider } from './vendor/constellation-sdk/packages/protocol/runtime/node-runtime.mjs';
import { admitUnrealClaudeRelease, checkReleaseExecutable, recheckUnrealClaudeRelease, resolveAdmittedLaunch } from './release.mjs';
import { digestFile, readCanonical, refuse } from './files.mjs';

export async function bootstrapLaunch(configuration,{configurationFile,configurationSha256,assertCustody}) {
  if(typeof assertCustody!=='function')refuse('UNREAL_BOOTSTRAP_CUSTODY');
  assertCustody();
  requireSdkRuntimeProvider();
  const admission = admitUnrealClaudeRelease({ directory: configuration.releaseDirectory, authorityDirectory: configuration.authorityDirectory,
    expected: { platform: configuration.platform, architecture: configuration.architecture, unrealVersion: configuration.unrealVersion } });
  if(process.versions.node!==admission.runtime.nodeVersion||process.versions.openssl!==admission.runtime.opensslVersion)refuse('UNREAL_RELEASE_COMPILED_RUNTIME_IDENTITY');
  const signedPaths = resolveAdmittedLaunch(admission);
  const current=()=>{
    assertCustody();
    if(readCanonical(configurationFile,16384,true).sha256!==configurationSha256)refuse('UNREAL_BOOTSTRAP_CONFIGURATION_CHANGED');
    recheckUnrealClaudeRelease(admission);
  };
  const external=(file,signed,pin,maximum)=>{
    current();assertNodeProtectedPath(path.dirname(file),true);assertNodeProtectedPath(file);
    const descriptor=checkReleaseExecutable(admission,signed),actual=digestFile(file,maximum);
    if(actual.sha256!==pin||descriptor.sha256!==pin||actual.byteLength!==descriptor.size)refuse('UNREAL_RELEASE_RUNTIME_MISMATCH');
    return Object.freeze({path:file,sha256:pin,size:actual.byteLength});
  };
  external(configuration.nodeExecutable,signedPaths.runtime,configuration.nodeSha256,768*1024*1024);
  external(configuration.guardExecutable,signedPaths.confinementEntry,configuration.guardSha256,128*1024*1024);
  if(realpathSync(process.execPath)!==configuration.nodeExecutable)refuse('UNREAL_RELEASE_RUNTIME_MISMATCH');
  // The admitted derivative has its own hash; an inherited original-SDK selector must never re-exec its unsigned source image.
  for(const name of Object.keys(process.env))if(/^KI_SDK_RUNTIME_/i.test(name))delete process.env[name];
  const paths=Object.freeze({...signedPaths,runtime:configuration.nodeExecutable,confinementEntry:configuration.guardExecutable});
  const checkExecutable=absolutePath=>{
    if(absolutePath===configuration.nodeExecutable)return external(absolutePath,signedPaths.runtime,configuration.nodeSha256,768*1024*1024);
    if(absolutePath===configuration.guardExecutable)return external(absolutePath,signedPaths.confinementEntry,configuration.guardSha256,128*1024*1024);
    current();return checkReleaseExecutable(admission,absolutePath);
  };
  const { runAdmittedUnrealClaude } = await import(pathToFileURL(paths.transportEntry).href);
  if (typeof runAdmittedUnrealClaude !== 'function') refuse('UNREAL_RELEASE_TRANSPORT_ENTRY');
  await runAdmittedUnrealClaude({ configuration, admission, paths, recheck:current,checkExecutable });
}
