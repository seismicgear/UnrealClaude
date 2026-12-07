// Copyright Natali Caggiano. All Rights Reserved.
#include "confinement-common.h"
#include <iostream>
#include <memory>
#include <cstring>
#include <algorithm>
#include <cstdlib>
#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#include <io.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif
#include <sys/stat.h>
#include <openssl/crypto.h>
#endif

namespace kiuc {
namespace {
bool beneath(const fs::path& child,const fs::path& parent) {
  auto c=child.lexically_normal(),p=parent.lexically_normal();
  auto ci=c.begin();
  for(auto pi=p.begin();pi!=p.end();++pi,++ci){
    if(ci==c.end())return false;
#ifdef _WIN32
    if(_wcsicmp(ci->c_str(),pi->c_str()))return false;
#else
    if(*ci!=*pi)return false;
#endif
  }
  return true;
}
fs::path this_executable() {
#ifdef _WIN32
  std::vector<wchar_t> name(32768);
  DWORD size=GetModuleFileNameW(nullptr,name.data(),static_cast<DWORD>(name.size()));
  if(!size||size>=name.size())fail("GUARD_IDENTITY");
  return fs::path(std::wstring(name.data(),size));
#elif defined(__APPLE__)
  return macos_this_executable();
#else
  char name[32768];auto size=readlink("/proc/self/exe",name,sizeof(name)-1);
  if(size<=0||static_cast<std::size_t>(size)>=sizeof(name)-1)fail("GUARD_IDENTITY");
  return fs::path(std::string(name,static_cast<std::size_t>(size)));
#endif
}
int bootstrap(const std::string& file,const std::string& lock) {
  const fs::path configFile=absolute_path(file);require_protected_path(configFile,false);
  Json config=read_json(configFile,16384);
  require_keys(config,{"schema","guardExecutable","guardSha256","nodeExecutable","nodeSha256","bootstrapFile","bootstrapSha256","bootstrapLockSha256","authorityDirectory","releaseDirectory","platform","architecture","unrealVersion"});
  if(string_field(config,"schema")!="ki.unrealclaude.bootstrap.v1")fail("BOOTSTRAP_SCHEMA");
  for(const char* digest:{"guardSha256","nodeSha256","bootstrapSha256","bootstrapLockSha256"})require_digest(string_field(config,digest));
  if(string_field(config,"bootstrapLockSha256")!=lock)fail("BOOTSTRAP_LOCK");
  const auto guard=absolute_path(string_field(config,"guardExecutable"));
  const auto node=absolute_path(string_field(config,"nodeExecutable"));
  const auto script=absolute_path(string_field(config,"bootstrapFile"));
  const auto authority=absolute_path(string_field(config,"authorityDirectory"));
  const auto release=absolute_path(string_field(config,"releaseDirectory"));
  for(const auto& independent:{configFile,guard,node,script,authority})if(beneath(independent,release))fail("BOOTSTRAP_SELF_TRUST");
  require_protected_path(authority,true);
  if(!fs::equivalent(this_executable(),guard)||sha256_file(guard)!=string_field(config,"guardSha256")||
    sha256_file(node)!=string_field(config,"nodeSha256")||sha256_file(script)!=string_field(config,"bootstrapSha256"))fail("BOOTSTRAP_PIN");
#ifdef _WIN32
  if(string_field(config,"platform")!="win32")fail("BOOTSTRAP_PLATFORM");
  return launch_windows_bootstrap(config,configFile);
#elif defined(__APPLE__)
  if(string_field(config,"platform")!="darwin")fail("BOOTSTRAP_PLATFORM");
  return launch_macos_bootstrap(config,configFile);
#elif defined(__linux__)
  if(string_field(config,"platform")!="linux")fail("BOOTSTRAP_PLATFORM");
  // Static guard scrubs interpreter/linker injection before the first Node instruction runs.
  auto env=clean_environment(inherited_environment());
  std::vector<std::string> storage;
  for(const auto& pair:env)storage.push_back(pair.first+"="+pair.second);
  std::vector<char*> environment;for(auto& pair:storage)environment.push_back(pair.data());environment.push_back(nullptr);
  std::vector<std::string> args={node.u8string(),script.u8string(),"--lock-sha256",lock,"--configuration",configFile.u8string()};
  std::vector<char*> argv;for(auto& arg:args)argv.push_back(arg.data());argv.push_back(nullptr);
  int executable=open(node.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
  if(executable<0||sha256_descriptor(executable)!=string_field(config,"nodeSha256"))fail("BOOTSTRAP_PIN");
  if(chdir(script.parent_path().c_str()))fail("BOOTSTRAP_DIRECTORY");
  const auto parent=getppid();if(prctl(PR_SET_PDEATHSIG,SIGTERM)||getppid()!=parent)fail("BOOTSTRAP_PARENT");
  fexecve(executable,argv.data(),environment.data());close(executable);fail("BOOTSTRAP_EXEC");
#else
  fail("UNSUPPORTED_PLATFORM");
#endif
}
int bridge_relay(const std::string& runtimeFile,const std::string& runtimeDigest,
                 const std::string& entryFile,const std::string& entryDigest) {
  const auto runtime=absolute_path(runtimeFile),entry=absolute_path(entryFile);
  require_digest(runtimeDigest);require_digest(entryDigest);
  if(sha256_file(runtime)!=runtimeDigest)fail("RELAY_RUNTIME_PIN");
  const auto inherited=inherited_environment();
  const auto supplied=inherited.find("UNREALCLAUDE_SESSION_PROXY");
  if(supplied==inherited.end())fail("RELAY_PROXY");
  const std::string proxy=supplied->second,prefix="http://127.0.0.1:";
  if(proxy.rfind(prefix,0)!=0||proxy.size()>prefix.size()+5||proxy.size()<=prefix.size())fail("RELAY_PROXY");
  const std::string port=proxy.substr(prefix.size());
  if(port[0]=='0'||!std::all_of(port.begin(),port.end(),[](char c){return c>='0'&&c<='9';})||std::stoul(port)>65535)fail("RELAY_PROXY");
#ifdef _WIN32
  return launch_windows_bridge_relay(runtime,runtimeDigest,entry,entryDigest,proxy);
#elif defined(__APPLE__)
  return launch_macos_bridge_relay(runtime,runtimeDigest,entry,entryDigest,proxy);
#else
  const std::string source=read_pinned_entry(entry,entryDigest);
  auto env=clean_environment(inherited);env["UNREALCLAUDE_SESSION_PROXY"]=proxy;
  std::vector<std::string> storage;for(const auto& pair:env)storage.push_back(pair.first+"="+pair.second);
  std::vector<char*> environment;for(auto& pair:storage)environment.push_back(pair.data());environment.push_back(nullptr);
  // This is verified public relay source. Private MCP messages remain entirely on stdio.
  std::vector<std::string> args={runtime.u8string(),"--input-type=module","--eval",source};
  std::vector<char*> argv;for(auto& arg:args)argv.push_back(arg.data());argv.push_back(nullptr);
  const int image=open(runtime.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
  if(image<0||sha256_descriptor(image)!=runtimeDigest)fail("RELAY_RUNTIME_PIN");
  const auto parent=getppid();if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent)fail("RELAY_PARENT");
  fexecve(image,argv.data(),environment.data());close(image);fail("RELAY_EXEC");
#endif
}
}
}
int main(int argc,char** argv) {
  std::unique_ptr<kiuc::Control> control;
  try {
#ifdef _WIN32
    int wideCount=0;
    wchar_t** wide=CommandLineToArgvW(GetCommandLineW(),&wideCount);
    if(!wide)kiuc::fail("GUARD_ARGUMENTS");
    std::vector<std::string> argumentStorage;
    try{
      for(int i=0;i<wideCount;++i){
        int length=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,wide[i],-1,nullptr,0,nullptr,nullptr);
        if(length<1)kiuc::fail("GUARD_ARGUMENTS");
        std::string value(static_cast<std::size_t>(length),'\0');
        if(!WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,wide[i],-1,value.data(),length,nullptr,nullptr))kiuc::fail("GUARD_ARGUMENTS");
        value.pop_back();argumentStorage.push_back(std::move(value));
      }
      LocalFree(wide);
    }catch(...){LocalFree(wide);throw;}
    std::vector<char*> argumentPointers;for(auto& value:argumentStorage)argumentPointers.push_back(value.data());argumentPointers.push_back(nullptr);
    argc=wideCount;argv=argumentPointers.data();
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    const int service=kiuc::windows_service_command(argc,argv);
    if(service>=0)return service;
#else
    signal(SIGPIPE,SIG_IGN);
    // Static linkage does not disable OpenSSL's configurable provider loader.
    // Pin the compiled provider and disable its config before the first digest.
    unsetenv("OPENSSL_CONF");unsetenv("OPENSSL_CONF_INCLUDE");unsetenv("OPENSSL_MODULES");unsetenv("OPENSSL_ENGINES");
    if(!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG,nullptr)||OpenSSL_version_num()<0x305000a0L)
      kiuc::fail("NATIVE_CRYPTO_PROVIDER");
#if defined(__APPLE__)
    kiuc::require_macos_hardened_guard();
    const int worker=kiuc::macos_worker_command(argc,argv);
    if(worker>=0)return worker;
#endif
#endif
    if(argc==5&&std::strcmp(argv[1],"--bootstrap")==0&&std::strcmp(argv[3],"--lock-sha256")==0)
      return kiuc::bootstrap(argv[2],argv[4]);
    if(argc==10&&std::strcmp(argv[1],"--bridge-relay")==0&&std::strcmp(argv[2],"--runtime")==0&&
       std::strcmp(argv[4],"--runtime-sha256")==0&&std::strcmp(argv[6],"--entry")==0&&std::strcmp(argv[8],"--entry-sha256")==0)
      return kiuc::bridge_relay(argv[3],argv[5],argv[7],argv[9]);
    if(argc!=3||std::strcmp(argv[1],"--control-fd")||std::strcmp(argv[2],"3"))kiuc::fail("GUARD_ARGUMENTS");
    control=std::make_unique<kiuc::Control>(3);
    const auto first=control->receive();
    if(first.type!=1||first.channel!=0)kiuc::fail("BOOT_FRAME");
    auto boot=kiuc::parse_json(std::string(first.data.begin(),first.data.end()));kiuc::validate_boot(boot);
#ifdef _WIN32
    return kiuc::run_windows_confinement(boot,*control);
#elif defined(__APPLE__)
    return kiuc::run_macos_confinement(boot,*control);
#else
    return kiuc::run_linux_confinement(boot,*control);
#endif
  }catch(...){
    // Parse failures can contain excerpts of private environment values. Never print exception text.
    if(control){try{control->send_json(9,0,{{"code","NATIVE_CUSTODY_FAILED"}});}catch(...){}}
    else std::cerr<<"UnrealClaude native custody admission failed.\n";
    return 1;
  }
}
