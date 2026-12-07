// Copyright Natali Caggiano. All Rights Reserved.
#include "confinement-common.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <fstream>
#include <set>
#include <sstream>
#include <cstring>
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <io.h>
#include <fcntl.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/evp.h>
extern char** environ;
#endif

namespace kiuc {
[[noreturn]] void fail(const char* code) { throw std::runtime_error(code); }
namespace {
void exact_read(int fd, void* value, std::size_t length) {
  auto* data = static_cast<std::uint8_t*>(value);
  while (length) {
#ifdef _WIN32
    const auto count = _read(fd, data, static_cast<unsigned>(std::min(length,MaxFrame)));
    if (count < 0 && GetLastError() == ERROR_OPERATION_ABORTED) fail("CONTROL_CLOSED");
#else
    const auto count = read(fd, data, length);
#endif
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) fail("CONTROL_CLOSED");
    data += count; length -= static_cast<std::size_t>(count);
  }
}
void exact_write(int fd, const void* value, std::size_t length) {
  const auto* data = static_cast<const std::uint8_t*>(value);
  while (length) {
#ifdef _WIN32
    const auto count = _write(fd, data, static_cast<unsigned>(std::min(length,MaxFrame)));
    if (count < 0 && GetLastError() == ERROR_OPERATION_ABORTED) fail("CONTROL_CLOSED");
#else
    const auto count = write(fd, data, length);
#endif
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) fail("CONTROL_CLOSED");
    data += count; length -= static_cast<std::size_t>(count);
  }
}
std::uint32_t decode32(const std::uint8_t* bytes) {
  return (std::uint32_t(bytes[0])<<24) | (std::uint32_t(bytes[1])<<16) | (std::uint32_t(bytes[2])<<8) | bytes[3];
}
void encode32(std::uint8_t* bytes,std::uint32_t value) {
  for(int i=3;i>=0;--i) { bytes[i]=static_cast<std::uint8_t>(value); value>>=8; }
}
std::string upper(std::string value) {
  for(char& c:value)c=static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return value;
}
std::string hex(const unsigned char* bytes,std::size_t size) {
  const char* digits="0123456789abcdef";
  std::string out(size*2,'0');
  for(std::size_t i=0;i<size;++i){out[i*2]=digits[bytes[i]>>4];out[i*2+1]=digits[bytes[i]&15];}
  return out;
}
#ifdef _WIN32
std::string utf8(const wchar_t* value) {
  int size=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,value,-1,nullptr,0,nullptr,nullptr);
  if(size<1)fail("ENVIRONMENT_ENCODING");
  std::string out(static_cast<std::size_t>(size),'\0');
  if(!WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,value,-1,out.data(),size,nullptr,nullptr))fail("ENVIRONMENT_ENCODING");
  out.pop_back();return out;
}
void protected_component(const fs::path& path,bool directory,bool ancestor) {
  DWORD attrs=GetFileAttributesW(path.c_str());
  if(attrs==INVALID_FILE_ATTRIBUTES || (attrs&FILE_ATTRIBUTE_REPARSE_POINT) || ((attrs&FILE_ATTRIBUTE_DIRECTORY)!=0)!=directory)fail("UNPROTECTED_PATH");
  HANDLE file=CreateFileW(path.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
    FILE_FLAG_OPEN_REPARSE_POINT|(directory?FILE_FLAG_BACKUP_SEMANTICS:0),nullptr);
  if(file==INVALID_HANDLE_VALUE)fail("UNPROTECTED_PATH");
  PSECURITY_DESCRIPTOR descriptor=nullptr;PSID owner=nullptr;PACL dacl=nullptr;
  bool good=GetSecurityInfo(file,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&descriptor)==ERROR_SUCCESS && owner && dacl;
  HANDLE token=nullptr;
  if(!OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&token) && GetLastError()==ERROR_NO_TOKEN)OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token);
  DWORD count=0;
  if(token)GetTokenInformation(token,TokenUser,nullptr,0,&count);
  std::vector<unsigned char> info(count);
  good=good && token && count && GetTokenInformation(token,TokenUser,info.data(),count,&count);
  BYTE system[SECURITY_MAX_SID_SIZE],admins[SECURITY_MAX_SID_SIZE],installer[SECURITY_MAX_SID_SIZE];
  DWORD systemSize=sizeof(system),adminSize=sizeof(admins),installerSize=sizeof(installer);
  wchar_t domain[256];DWORD domainSize=256;SID_NAME_USE use;
  bool haveInstaller=LookupAccountNameW(nullptr,L"NT SERVICE\\TrustedInstaller",installer,&installerSize,domain,&domainSize,&use)!=0;
  good=good && CreateWellKnownSid(WinLocalSystemSid,nullptr,system,&systemSize) && CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,admins,&adminSize);
  auto trusted=[&](PSID sid){return IsValidSid(sid) && (EqualSid(sid,reinterpret_cast<TOKEN_USER*>(info.data())->User.Sid)||EqualSid(sid,system)||EqualSid(sid,admins)||(haveInstaller&&EqualSid(sid,installer)));};
  if(good)good=trusted(owner);
  DWORD writes=FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|FILE_DELETE_CHILD|DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL;
  if(!ancestor)writes|=FILE_WRITE_DATA|FILE_APPEND_DATA;
  for(DWORD i=0;good&&i<dacl->AceCount;++i){
    void* raw=nullptr;if(!GetAce(dacl,i,&raw)){good=false;break;}
    const ACE_HEADER* h=static_cast<ACE_HEADER*>(raw);if(h->AceFlags&INHERIT_ONLY_ACE)continue;
    if(h->AceType==ACCESS_ALLOWED_ACE_TYPE){
      const auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(raw);
      if((ace->Mask&writes)&&!trusted(const_cast<DWORD*>(&ace->SidStart)))good=false;
    }else if(h->AceType!=ACCESS_DENIED_ACE_TYPE&&h->AceType!=SYSTEM_AUDIT_ACE_TYPE)good=false;
  }
  if(token)CloseHandle(token);if(descriptor)LocalFree(descriptor);CloseHandle(file);
  if(!good)fail("UNPROTECTED_PATH");
}
#else
void protected_component(const fs::path& path,bool directory,bool) {
  struct stat st{};
  if(lstat(path.c_str(),&st) || S_ISLNK(st.st_mode) || (directory?!S_ISDIR(st.st_mode):!S_ISREG(st.st_mode)) ||
    (st.st_uid!=geteuid() && st.st_uid!=0) || (st.st_mode&(S_IWGRP|S_IWOTH)) || (!directory&&st.st_nlink!=1))fail("UNPROTECTED_PATH");
}
#endif
}

Control::Control(int descriptor):descriptor_(descriptor) {
  if(descriptor<3)fail("CONTROL_DESCRIPTOR");
#ifdef _WIN32
  if(_setmode(descriptor,_O_BINARY)==-1)fail("CONTROL_DESCRIPTOR");
#endif
}
Frame Control::receive() {
  std::uint8_t header[9];exact_read(descriptor_,header,sizeof(header));
  auto length=decode32(header+5);
  if(!header[0] || header[0]>9 || length>MaxFrame)fail("CONTROL_FRAME");
  Frame frame{header[0],decode32(header+1),std::vector<std::uint8_t>(length)};
  if(length)exact_read(descriptor_,frame.data.data(),length);
  return frame;
}
void Control::send(std::uint8_t type,std::uint32_t channel,const std::vector<std::uint8_t>& data) {
  if(!type||type>9||data.size()>MaxFrame)fail("CONTROL_FRAME");
  std::lock_guard<std::mutex> lock(output_);
  std::uint8_t header[9]={type};encode32(header+1,channel);encode32(header+5,static_cast<std::uint32_t>(data.size()));
  exact_write(descriptor_,header,sizeof(header));if(!data.empty())exact_write(descriptor_,data.data(),data.size());
}
void Control::send_json(std::uint8_t type,std::uint32_t channel,const Json& value) {
  const std::string encoded=value.dump();send(type,channel,{encoded.begin(),encoded.end()});
}
Json parse_json(const std::string& text) {
  if(text.empty()||text.size()>MaxFrame)fail("JSON_SIZE");
  std::vector<std::set<std::string>> keys;
  return Json::parse(text,[&](int depth,Json::parse_event_t event,Json& value){
    if(depth>16)fail("JSON_DEPTH");
    if(event==Json::parse_event_t::object_start)keys.emplace_back();
    else if(event==Json::parse_event_t::key){if(keys.empty()||!keys.back().insert(value.get<std::string>()).second)fail("JSON_DUPLICATE");}
    else if(event==Json::parse_event_t::object_end){if(keys.empty())fail("JSON_OBJECT");keys.pop_back();}
    return true;
  });
}
Json read_json(const fs::path& file,std::size_t limit) {
  const auto size=fs::file_size(file);
  if(size<1||size>limit||limit>MaxFrame)fail("JSON_SIZE");
  std::ifstream stream(file,std::ios::binary);std::string text(static_cast<std::size_t>(size),'\0');
  if(!stream.read(text.data(),static_cast<std::streamsize>(text.size()))||stream.peek()!=std::char_traits<char>::eof())fail("JSON_READ");
  return parse_json(text);
}
std::string string_field(const Json& value,const char* key,std::size_t limit) {
  if(!value.is_object()||!value.contains(key)||!value.at(key).is_string())fail("JSON_FIELD");
  auto result=value.at(key).get<std::string>();
  if(result.empty()||result.size()>limit||result.find('\0')!=std::string::npos)fail("JSON_FIELD");
  return result;
}
void require_keys(const Json& value,const std::vector<std::string>& keys) {
  if(!value.is_object()||value.size()!=keys.size())fail("JSON_KEYS");
  for(const auto& key:keys)if(!value.contains(key))fail("JSON_KEYS");
}
void require_digest(const std::string& digest) {
  if(digest.size()!=64||!std::all_of(digest.begin(),digest.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');}))fail("DIGEST_FORMAT");
}
fs::path absolute_path(const std::string& value) {
  if(value.empty()||value.size()>32768||value.find('\0')!=std::string::npos||value.find('\r')!=std::string::npos||value.find('\n')!=std::string::npos)fail("ABSOLUTE_PATH");
  auto path=fs::u8path(value);
  if(!path.is_absolute())fail("ABSOLUTE_PATH");
#ifdef _WIN32
  if(path.native().rfind(L"\\\\",0)==0)fail("NETWORK_PATH");
#endif
  for(const auto& component:path)if(component=="..")fail("PARENT_PATH");
  return path.lexically_normal();
}
void require_protected_path(const fs::path& path,bool directory) {
  if(!path.is_absolute())fail("ABSOLUTE_PATH");
  protected_component(path,directory,false);
  for(auto parent=path.parent_path();!parent.empty();parent=parent.parent_path()){
    protected_component(parent,true,true);if(parent==parent.root_path())break;
  }
}
std::string sha256_descriptor(int descriptor) {
  std::array<unsigned char,65536> data{};
#ifdef _WIN32
  if(_lseeki64(descriptor,0,SEEK_SET)<0)fail("HASH_SEEK");
  BCRYPT_ALG_HANDLE algorithm=nullptr;BCRYPT_HASH_HANDLE hash=nullptr;
  if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)fail("HASH_PROVIDER");
  DWORD objectSize=0,returned=0;
  if(BCryptGetProperty(algorithm,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&objectSize),sizeof(objectSize),&returned,0)<0){BCryptCloseAlgorithmProvider(algorithm,0);fail("HASH_PROVIDER");}
  std::vector<unsigned char> object(objectSize);std::array<unsigned char,32> digest{};
  bool good=BCryptCreateHash(algorithm,&hash,object.data(),objectSize,nullptr,0,0)>=0;
  std::uint64_t total=0;
  while(good){int count=_read(descriptor,data.data(),static_cast<unsigned>(data.size()));if(count<0){good=false;break;}if(!count)break;
    total+=count;if(total>1024ULL*1024*1024){good=false;break;}good=BCryptHashData(hash,data.data(),count,0)>=0;}
  good=good && BCryptFinishHash(hash,digest.data(),static_cast<ULONG>(digest.size()),0)>=0;
  if(hash)BCryptDestroyHash(hash);BCryptCloseAlgorithmProvider(algorithm,0);
#else
  if(lseek(descriptor,0,SEEK_SET)<0)fail("HASH_SEEK");
  EVP_MD_CTX* hash=EVP_MD_CTX_new();if(!hash)fail("HASH_PROVIDER");
  bool good=EVP_DigestInit_ex(hash,EVP_sha256(),nullptr)==1;
  std::uint64_t total=0;
  while(good){auto count=read(descriptor,data.data(),data.size());if(count<0&&errno==EINTR)continue;if(count<0){good=false;break;}if(!count)break;
    total+=static_cast<std::uint64_t>(count);if(total>1024ULL*1024*1024){good=false;break;}good=EVP_DigestUpdate(hash,data.data(),static_cast<std::size_t>(count))==1;}
  std::array<unsigned char,32> digest{};unsigned int length=0;
  good=good && EVP_DigestFinal_ex(hash,digest.data(),&length)==1 && length==digest.size();EVP_MD_CTX_free(hash);
#endif
  if(!good||!total)fail("HASH_READ");return hex(digest.data(),digest.size());
}
std::string sha256_file(const fs::path& path) {
  require_protected_path(path,false);
#ifdef _WIN32
  int descriptor=_wopen(path.c_str(),_O_RDONLY|_O_BINARY|_O_NOINHERIT);
#else
  int descriptor=open(path.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
#endif
  if(descriptor<0)fail("HASH_OPEN");
  try{auto digest=sha256_descriptor(descriptor);
#ifdef _WIN32
    _close(descriptor);
#else
    close(descriptor);
#endif
    return digest;
  }catch(...){
#ifdef _WIN32
    _close(descriptor);
#else
    close(descriptor);
#endif
    throw;
  }
}
std::string read_pinned_entry(const fs::path& path,const std::string& expectedDigest) {
  require_digest(expectedDigest);require_protected_path(path,false);
  const auto size=fs::file_size(path);
  if(size<1||size>16384)fail("RELAY_SOURCE_BOUND");
  std::ifstream file(path,std::ios::binary);std::string source(static_cast<std::size_t>(size),'\0');
  if(!file.read(source.data(),static_cast<std::streamsize>(source.size()))||file.peek()!=std::char_traits<char>::eof()||source.find('\0')!=std::string::npos)fail("RELAY_SOURCE_READ");
  std::array<unsigned char,32> digest{};
#ifdef _WIN32
  BCRYPT_ALG_HANDLE algorithm=nullptr;BCRYPT_HASH_HANDLE state=nullptr;
  if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)fail("HASH_PROVIDER");
  DWORD objectSize=0,returned=0;
  if(BCryptGetProperty(algorithm,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&objectSize),sizeof(objectSize),&returned,0)<0){BCryptCloseAlgorithmProvider(algorithm,0);fail("HASH_PROVIDER");}
  std::vector<unsigned char> object(objectSize);
  bool good=BCryptCreateHash(algorithm,&state,object.data(),objectSize,nullptr,0,0)>=0;
  good=good&&BCryptHashData(state,reinterpret_cast<PUCHAR>(source.data()),static_cast<ULONG>(source.size()),0)>=0;
  good=good&&BCryptFinishHash(state,digest.data(),static_cast<ULONG>(digest.size()),0)>=0;
  if(state)BCryptDestroyHash(state);BCryptCloseAlgorithmProvider(algorithm,0);
#else
  unsigned int length=0;
  const bool good=EVP_Digest(source.data(),source.size(),digest.data(),&length,EVP_sha256(),nullptr)==1&&length==digest.size();
#endif
  if(!good||hex(digest.data(),digest.size())!=expectedDigest)fail("RELAY_SOURCE_PIN");
  return source;
}
std::map<std::string,std::string> inherited_environment() {
  std::map<std::string,std::string> env;
#ifdef _WIN32
  wchar_t* block=GetEnvironmentStringsW();if(!block)fail("ENVIRONMENT_READ");
  try{for(wchar_t* entry=block;*entry;entry+=wcslen(entry)+1){std::string value=utf8(entry);auto split=value.find('=');
    if(split!=std::string::npos&&split>0)env[value.substr(0,split)]=value.substr(split+1);}FreeEnvironmentStringsW(block);}
  catch(...){FreeEnvironmentStringsW(block);throw;}
#else
  for(char** p=environ;p&&*p;++p){std::string value(*p);auto split=value.find('=');if(split!=std::string::npos&&split>0)env[value.substr(0,split)]=value.substr(split+1);}
#endif
  return env;
}
std::map<std::string,std::string> clean_environment(const std::map<std::string,std::string>& input) {
  std::map<std::string,std::string> env;
  for(const auto& pair:input){
    auto key=upper(pair.first);
    if(key=="NODE_OPTIONS"||key=="NODE_PATH"||key=="BUN_OPTIONS"||key=="BUN_INSPECT"||key=="BUN_INSPECT_CONNECT_TO"||key=="BUN_TLS_VERBOSE_DEBUG"||
      key=="SSLKEYLOGFILE"||key=="OPENSSL_CONF"||key=="OPENSSL_CONF_INCLUDE"||key=="OPENSSL_MODULES"||key=="OPENSSL_ENGINES"||
      key=="GLIBC_TUNABLES"||key=="GCONV_PATH"||key=="LOCPATH"||key=="CLAUDE_CODE_PROCESS_WRAPPER"||key=="UNREAL_MCP_URL"||key=="UNREAL_MCP_TOKEN"||
      key.rfind("LD_",0)==0||key.rfind("DYLD_",0)==0||key.rfind("UNREALCLAUDE_",0)==0||key.rfind("UNREAL_MCP_",0)==0)continue;
    env.emplace(pair);
  }
  env["NODE_TLS_REJECT_UNAUTHORIZED"]="1";
  return env;
}
std::map<std::string,std::string> boot_environment(const Json& boot) {
  if(!boot.at("env").is_object()||boot.at("env").size()>1024)fail("ENVIRONMENT_SIZE");
  std::map<std::string,std::string> result;std::size_t size=0;
  for(auto it=boot.at("env").begin();it!=boot.at("env").end();++it){
    if(it.key().empty()||it.key().size()>256||it.key().find('=')!=std::string::npos||it.key().find('\0')!=std::string::npos||!it.value().is_string())fail("ENVIRONMENT_FIELD");
    auto value=it.value().get<std::string>();if(value.find('\0')!=std::string::npos)fail("ENVIRONMENT_FIELD");
    size+=it.key().size()+value.size();if(size>49152)fail("ENVIRONMENT_SIZE");result.emplace(it.key(),std::move(value));
  }
  return clean_environment(result);
}
void validate_boot(const Json& boot) {
  require_keys(boot,{"schema","executable","executableSha256","argv","cwd","env","enforceTransportSettings"});
  if(string_field(boot,"schema")!="ki.unrealclaude.confinement.v1"||!boot.at("enforceTransportSettings").is_boolean()||!boot.at("enforceTransportSettings").get<bool>())fail("BOOT_SCHEMA");
  absolute_path(string_field(boot,"executable"));absolute_path(string_field(boot,"cwd"));require_digest(string_field(boot,"executableSha256"));
  if(!boot.at("argv").is_array()||boot.at("argv").size()>128)fail("ARGUMENTS_SIZE");
  std::size_t size=0;
  for(const auto& arg:boot.at("argv")){
    if(!arg.is_string())fail("ARGUMENTS_TYPE");auto value=arg.get<std::string>();
    if(value.find('\0')!=std::string::npos||value.size()>16384)fail("ARGUMENTS_SIZE");size+=value.size();
    if(value=="--settings"||value.rfind("--settings=",0)==0||value=="--dangerously-skip-permissions"&&std::count(boot.at("argv").begin(),boot.at("argv").end(),arg)>1)fail("ARGUMENT_OVERRIDE");
  }
  if(size>32768)fail("ARGUMENTS_SIZE");boot_environment(boot);
}
void enforce_transport_environment(std::map<std::string,std::string>& env,std::uint16_t port) {
  const std::string proxy="http://127.0.0.1:"+std::to_string(port);
  const std::set<std::string> replace={"HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY","UNREALCLAUDE_SESSION_PROXY","NODE_TLS_REJECT_UNAUTHORIZED","DISABLE_UPDATES","DISABLE_AUTOUPDATER","MCP_CONNECTION_NONBLOCKING"};
  for(auto it=env.begin();it!=env.end();)if(replace.count(upper(it->first)))it=env.erase(it);else++it;
  env["HTTP_PROXY"]=proxy;env["HTTPS_PROXY"]=proxy;env["http_proxy"]=proxy;env["https_proxy"]=proxy;
  env["NO_PROXY"]="";env["no_proxy"]="";env["ALL_PROXY"]="";env["all_proxy"]="";
  env["UNREALCLAUDE_SESSION_PROXY"]=proxy;env["NODE_TLS_REJECT_UNAUTHORIZED"]="1";
  env["DISABLE_UPDATES"]="1";env["DISABLE_AUTOUPDATER"]="1";
  env["MCP_CONNECTION_NONBLOCKING"]="0";
}
std::vector<std::string> client_arguments(const Json& boot,const std::map<std::string,std::string>& env) {
  std::vector<std::string> args=boot.at("argv").get<std::vector<std::string>>();
  Json fixed=Json::object();
  for(const char* key:{"HTTP_PROXY","HTTPS_PROXY","http_proxy","https_proxy","NO_PROXY","no_proxy","ALL_PROXY","all_proxy","UNREALCLAUDE_SESSION_PROXY","NODE_TLS_REJECT_UNAUTHORIZED","DISABLE_UPDATES","DISABLE_AUTOUPDATER","MCP_CONNECTION_NONBLOCKING"})fixed[key]=env.at(key);
  args.push_back("--settings");args.push_back(Json{{"env",fixed}}.dump());return args;
}
}
