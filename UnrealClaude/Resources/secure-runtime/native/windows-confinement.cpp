// Copyright Natali Caggiano. All Rights Reserved.
#include "windows-confinement.h"
#ifdef _WIN32
#ifndef FD_SETSIZE
#define FD_SETSIZE 128
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <initguid.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <aclapi.h>
#include <sddl.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <shellapi.h>
#include <userenv.h>
#include <io.h>
#include <fcntl.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cwctype>
#include <deque>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <thread>

namespace kiuc {
namespace {
constexpr wchar_t ServiceName[] = L"KIUnrealClaudeConfinement";
constexpr wchar_t BrokerPipe[] = L"\\\\.\\pipe\\KI.UnrealClaude.Confinement.v1";
constexpr wchar_t RegistryPath[] = L"SOFTWARE\\KuykendallIndustries\\UnrealClaude\\Confinement";
constexpr DWORD IoTimeoutMs = 5000;
constexpr std::uint64_t MaxImageBytes = 1024ULL * 1024 * 1024;

struct Handle {
  HANDLE value = INVALID_HANDLE_VALUE;
  Handle() = default;
  explicit Handle(HANDLE h) : value(h) {}
  ~Handle() { reset(); }
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  Handle(Handle&& h) noexcept : value(h.release()) {}
  Handle& operator=(Handle&& h) noexcept { if (this != &h) reset(h.release()); return *this; }
  bool valid() const { return value && value != INVALID_HANDLE_VALUE; }
  HANDLE get() const { return value; }
  HANDLE release() { HANDLE h = value; value = INVALID_HANDLE_VALUE; return h; }
  void reset(HANDLE h = INVALID_HANDLE_VALUE) { if (valid()) CloseHandle(value); value = h; }
};

struct LocalMemory {
  HLOCAL value = nullptr;
  ~LocalMemory() { if (value) LocalFree(value); }
};

std::wstring wide(const std::string& text) {
  if (text.empty()) return {};
  int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
  if (n < 1) fail("WINDOWS_ENCODING");
  std::wstring out(static_cast<std::size_t>(n), L'\0');
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(), n)) fail("WINDOWS_ENCODING");
  return out;
}

std::string narrow(const std::wstring& text) {
  if (text.empty()) return {};
  int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
  if (n < 1) fail("WINDOWS_ENCODING");
  std::string out(static_cast<std::size_t>(n), '\0');
  if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(), n, nullptr, nullptr)) fail("WINDOWS_ENCODING");
  return out;
}

bool same_path(const fs::path& a, const fs::path& b) {
  const auto left = a.lexically_normal().native(), right = b.lexically_normal().native();
  return CompareStringOrdinal(left.c_str(), static_cast<int>(left.size()), right.c_str(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

fs::path self_image() {
  std::wstring text(32768, L'\0');
  DWORD n = GetModuleFileNameW(nullptr, text.data(), static_cast<DWORD>(text.size()));
  if (!n || n >= text.size()) fail("WINDOWS_IMAGE");
  text.resize(n); return fs::path(text);
}

fs::path process_image(HANDLE process) {
  std::wstring text(32768, L'\0'); DWORD n = static_cast<DWORD>(text.size());
  if (!QueryFullProcessImageNameW(process, 0, text.data(), &n) || !n) fail("WINDOWS_PROCESS_IMAGE");
  text.resize(n); return fs::path(text);
}

std::string token_sid(HANDLE token) {
  DWORD size = 0; GetTokenInformation(token, TokenUser, nullptr, 0, &size);
  if (!size || size > 65536) fail("WINDOWS_TOKEN");
  std::vector<std::uint8_t> bytes(size);
  if (!GetTokenInformation(token, TokenUser, bytes.data(), size, &size)) fail("WINDOWS_TOKEN");
  LPWSTR value = nullptr;
  if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(bytes.data())->User.Sid, &value)) fail("WINDOWS_TOKEN");
  LocalMemory release{value}; return narrow(value);
}

Handle current_token() {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &token)) fail("WINDOWS_TOKEN");
  return Handle(token);
}

std::uint64_t epoch_value(const Json& policy) {
  const auto value = string_field(policy, "securityEpoch", 20);
  if (value.empty() || value[0] == '0') fail("BROKER_EPOCH");
  std::uint64_t n = 0;
  for (char c : value) {
    if (c < '0' || c > '9' || n > (UINT64_MAX - (c - '0')) / 10) fail("BROKER_EPOCH");
    n = n * 10 + (c - '0');
  }
  return n;
}

std::uint64_t bounded_unsigned(const Json& object,const char* key,std::uint64_t minimum,std::uint64_t maximum) {
  const auto& item=object.at(key);
  if(!item.is_number_unsigned())fail("WINDOWS_INTEGER");
  const auto value=item.get<std::uint64_t>();
  if(value<minimum||value>maximum)fail("WINDOWS_INTEGER");
  return value;
}

std::string random_id() {
  std::array<std::uint8_t,16> bytes{};
  if (BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) fail("WINDOWS_RANDOM");
  constexpr char hex[] = "0123456789abcdef"; std::string out(32, '0');
  for (std::size_t i = 0; i < bytes.size(); ++i) { out[2*i] = hex[bytes[i] >> 4]; out[2*i+1] = hex[bytes[i] & 15]; }
  return out;
}

std::wstring quote(const std::wstring& arg) {
  std::wstring out = L"\""; std::size_t slashes = 0;
  for (wchar_t c : arg) {
    if (c == L'\\') { ++slashes; continue; }
    out.append(c == L'"' ? slashes * 2 + 1 : slashes, L'\\'); slashes = 0; out.push_back(c);
  }
  out.append(slashes * 2, L'\\'); out.push_back(L'"'); return out;
}

std::wstring command_line(const fs::path& executable, const std::vector<std::string>& argv) {
  std::wstring command = quote(executable.native());
  for (const auto& arg : argv) { command.push_back(L' '); command += quote(wide(arg)); }
  if (command.size() >= 32767) fail("WINDOWS_COMMAND_SIZE");
  return command;
}

struct FoldedLess {
  bool operator()(const std::wstring& a, const std::wstring& b) const {
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) == CSTR_LESS_THAN;
  }
};

std::vector<wchar_t> environment_block(const std::map<std::string,std::string>& input) {
  std::map<std::wstring,std::wstring,FoldedLess> sorted;
  for (const auto& entry : input) {
    auto key = wide(entry.first), value = wide(entry.second);
    auto [it, inserted] = sorted.emplace(key, value);
    if (!inserted && it->second != value) fail("WINDOWS_ENVIRONMENT_ALIAS");
  }
  std::vector<wchar_t> result;
  for (const auto& entry : sorted) {
    result.insert(result.end(), entry.first.begin(), entry.first.end()); result.push_back(L'=');
    result.insert(result.end(), entry.second.begin(), entry.second.end()); result.push_back(L'\0');
    if (result.size() >= 32766) fail("WINDOWS_ENVIRONMENT_SIZE");
  }
  result.push_back(L'\0'); if (result.size() == 1) result.push_back(L'\0'); return result;
}

struct Security {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
  explicit Security(const std::wstring& sddl) {
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) fail("WINDOWS_SECURITY_DESCRIPTOR");
    attributes.lpSecurityDescriptor = descriptor;
  }
  ~Security() { if (descriptor) LocalFree(descriptor); }
};

fs::path machine_root() {
  PWSTR raw = nullptr;
  if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &raw))) fail("WINDOWS_PROGRAM_DATA");
  fs::path root(raw); CoTaskMemFree(raw); return root / L"KI-UnrealClaude-Confinement";
}

void require_machine_path(const fs::path& path, bool directory) {
  require_protected_path(path, directory);
  Handle file(CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
    FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0), nullptr));
  if (!file.valid()) fail("BROKER_CUSTODY");
  PSID owner = nullptr; PACL acl = nullptr; PSECURITY_DESCRIPTOR raw = nullptr;
  if (GetSecurityInfo(file.get(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &acl, nullptr, &raw) != ERROR_SUCCESS) fail("BROKER_CUSTODY");
  LocalMemory release{raw};
  BYTE system[SECURITY_MAX_SID_SIZE], admins[SECURITY_MAX_SID_SIZE]; DWORD ns = sizeof(system), na = sizeof(admins);
  if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &ns) || !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &na) || !owner || !acl) fail("BROKER_CUSTODY");
  auto trusted = [&](PSID sid) { return IsValidSid(sid) && (EqualSid(sid,system) || EqualSid(sid,admins)); };
  if (!trusted(owner)) fail("BROKER_CUSTODY");
  constexpr DWORD writes = GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | DELETE | FILE_DELETE_CHILD | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;
  for (DWORD i = 0; i < acl->AceCount; ++i) {
    void* item = nullptr; if (!GetAce(acl, i, &item)) fail("BROKER_CUSTODY");
    const auto* header = static_cast<ACE_HEADER*>(item); if (header->AceFlags & INHERIT_ONLY_ACE) continue;
    if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
      const auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(item);
      if ((ace->Mask & writes) && !trusted(const_cast<DWORD*>(&ace->SidStart))) fail("BROKER_CUSTODY");
    } else if (header->AceType != ACCESS_DENIED_ACE_TYPE && header->AceType != SYSTEM_AUDIT_ACE_TYPE) fail("BROKER_CUSTODY");
  }
}

Handle locked_file(const fs::path& path) {
  Handle file(CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
  BY_HANDLE_FILE_INFORMATION info{};
  if (!file.valid() || !GetFileInformationByHandle(file.get(), &info) ||
      (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) || info.nNumberOfLinks != 1) fail("WINDOWS_LOCKED_FILE");
  return file;
}

std::string hash_handle(HANDLE file) {
  HANDLE copy = nullptr;
  if (!DuplicateHandle(GetCurrentProcess(), file, GetCurrentProcess(), &copy, 0, FALSE, DUPLICATE_SAME_ACCESS)) fail("WINDOWS_FILE_HANDLE");
  int descriptor = _open_osfhandle(reinterpret_cast<intptr_t>(copy), _O_RDONLY | _O_BINARY);
  if (descriptor < 0) { CloseHandle(copy); fail("WINDOWS_FILE_HANDLE"); }
  try { auto digest = sha256_descriptor(descriptor); _close(descriptor); return digest; }
  catch (...) { _close(descriptor); throw; }
}

Json pinned_json(const fs::path& path, const std::string& digest) {
  require_digest(digest); auto file = locked_file(path);
  if (hash_handle(file.get()) != digest) fail("BROKER_POLICY_PIN");
  LARGE_INTEGER size{}, zero{};
  if (!GetFileSizeEx(file.get(), &size) || size.QuadPart < 1 || size.QuadPart > MaxFrame || !SetFilePointerEx(file.get(), zero, nullptr, FILE_BEGIN)) fail("BROKER_POLICY_SIZE");
  std::string text(static_cast<std::size_t>(size.QuadPart), '\0'); DWORD read = 0;
  if (!ReadFile(file.get(), text.data(), static_cast<DWORD>(text.size()), &read, nullptr) || read != text.size()) fail("BROKER_POLICY_READ");
  return parse_json(text);
}

void copy_locked(HANDLE source, const fs::path& target, Security& security) {
  Handle output(CreateFileW(target.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, &security.attributes,
    CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr));
  if (!output.valid()) fail("BROKER_ARTIFACT_CREATE");
  LARGE_INTEGER zero{}; if (!SetFilePointerEx(source, zero, nullptr, FILE_BEGIN)) fail("BROKER_ARTIFACT_READ");
  std::array<std::uint8_t,65536> block{}; std::uint64_t total = 0;
  for (;;) {
    DWORD count = 0; if (!ReadFile(source, block.data(), static_cast<DWORD>(block.size()), &count, nullptr)) fail("BROKER_ARTIFACT_READ");
    if (!count) break; total += count; if (total > MaxImageBytes) fail("BROKER_ARTIFACT_SIZE");
    DWORD written = 0;
    if (!WriteFile(output.get(), block.data(), count, &written, nullptr) || written != count) fail("BROKER_ARTIFACT_WRITE");
  }
  if (!total || !FlushFileBuffers(output.get())) fail("BROKER_ARTIFACT_WRITE");
}

void publish_artifact(HANDLE source,const fs::path& target,const std::string& digest,Security& security) {
  if(fs::exists(target)){require_machine_path(target,false);auto existing=locked_file(target);
    if(hash_handle(existing.get())!=digest)fail("BROKER_INSTALL_ARTIFACT_PIN");return;}
  const auto temporary=target.parent_path()/fs::u8path("publish-"+random_id()+".tmp");
  try{
    copy_locked(source,temporary,security);
    {auto copy=locked_file(temporary);if(hash_handle(copy.get())!=digest)fail("BROKER_INSTALL_ARTIFACT_PIN");}
    if(!MoveFileExW(temporary.c_str(),target.c_str(),MOVEFILE_WRITE_THROUGH)){
      if(!fs::exists(target))fail("BROKER_INSTALL_PUBLISH");
      require_machine_path(target,false);auto existing=locked_file(target);
      if(hash_handle(existing.get())!=digest)fail("BROKER_INSTALL_ARTIFACT_PIN");
      DeleteFileW(temporary.c_str());
    }
  }catch(...){DeleteFileW(temporary.c_str());throw;}
}

struct RegisteredPolicy {
  fs::path config, executable;
  std::string configSha256, guardSha256;
  std::uint64_t epoch = 0;
};

void require_machine_registry(HKEY key) {
  PSID owner=nullptr;PACL acl=nullptr;PSECURITY_DESCRIPTOR raw=nullptr;
  if(GetSecurityInfo(key,SE_REGISTRY_KEY,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&acl,nullptr,&raw)!=ERROR_SUCCESS)fail("BROKER_REGISTRY_CUSTODY");
  LocalMemory release{raw};BYTE system[SECURITY_MAX_SID_SIZE],admins[SECURITY_MAX_SID_SIZE];DWORD ns=sizeof(system),na=sizeof(admins);
  if(!CreateWellKnownSid(WinLocalSystemSid,nullptr,system,&ns)||!CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,admins,&na)||!owner||!acl)fail("BROKER_REGISTRY_CUSTODY");
  auto trusted=[&](PSID sid){return IsValidSid(sid)&&(EqualSid(sid,system)||EqualSid(sid,admins));};
  if(!trusted(owner))fail("BROKER_REGISTRY_CUSTODY");
  constexpr DWORD writes=GENERIC_ALL|GENERIC_WRITE|WRITE_DAC|WRITE_OWNER|DELETE|KEY_SET_VALUE|KEY_CREATE_SUB_KEY|KEY_CREATE_LINK;
  for(DWORD i=0;i<acl->AceCount;++i){void* item=nullptr;if(!GetAce(acl,i,&item))fail("BROKER_REGISTRY_CUSTODY");
    const auto* header=static_cast<ACE_HEADER*>(item);if(header->AceFlags&INHERIT_ONLY_ACE)continue;
    if(header->AceType==ACCESS_ALLOWED_ACE_TYPE){const auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(item);
      if((ace->Mask&writes)&&!trusted(const_cast<DWORD*>(&ace->SidStart)))fail("BROKER_REGISTRY_CUSTODY");
    }else if(header->AceType!=ACCESS_DENIED_ACE_TYPE&&header->AceType!=SYSTEM_AUDIT_ACE_TYPE)fail("BROKER_REGISTRY_CUSTODY");
  }
}

std::wstring registry_string(HKEY key, const wchar_t* name) {
  DWORD type = 0, size = 0;
  if (RegQueryValueExW(key,name,nullptr,&type,nullptr,&size) != ERROR_SUCCESS || type != REG_SZ || size < 2 || size > 65536 || size%sizeof(wchar_t)) fail("BROKER_REGISTRY");
  std::vector<wchar_t> value(size / sizeof(wchar_t) + 1);
  if (RegQueryValueExW(key,name,nullptr,&type,reinterpret_cast<BYTE*>(value.data()),&size) != ERROR_SUCCESS || type!=REG_SZ || size<2 || size%sizeof(wchar_t) || value[size/sizeof(wchar_t)-1] != L'\0') fail("BROKER_REGISTRY");
  std::wstring result(value.data(),size/sizeof(wchar_t)-1);
  if(result.find(L'\0')!=std::wstring::npos)fail("BROKER_REGISTRY");return result;
}

RegisteredPolicy registered_policy() {
  HKEY key = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,RegistryPath,0,KEY_QUERY_VALUE | READ_CONTROL | KEY_WOW64_64KEY,&key) != ERROR_SUCCESS) fail("BROKER_NOT_ENROLLED");
  try {
    require_machine_registry(key);
    const auto record=parse_json(narrow(registry_string(key,L"Enrollment")));
    require_keys(record,{"schema","configFile","guardFile","configSha256","guardSha256","securityEpoch"});
    if(string_field(record,"schema")!="ki.unreal.windows-broker-enrollment.v1")fail("BROKER_REGISTRY_SCHEMA");
    RegisteredPolicy policy;
    policy.config = absolute_path(string_field(record,"configFile"));
    policy.executable = absolute_path(string_field(record,"guardFile"));
    policy.configSha256 = string_field(record,"configSha256"); require_digest(policy.configSha256);
    policy.guardSha256 = string_field(record,"guardSha256"); require_digest(policy.guardSha256);
    policy.epoch=epoch_value(record);
    RegCloseKey(key); return policy;
  } catch (...) { RegCloseKey(key); throw; }
}

void validate_policy(const Json& policy) {
  require_keys(policy,{"schema","securityEpoch","guardSha256","allowedUserSids","cliArtifacts","maxSessions","maxSessionSeconds"});
  if (string_field(policy,"schema") != "ki.unreal.windows-broker.v1") fail("BROKER_SCHEMA");
  epoch_value(policy); require_digest(string_field(policy,"guardSha256"));
  bounded_unsigned(policy,"maxSessions",1,4);bounded_unsigned(policy,"maxSessionSeconds",1,7200);
  const auto& users = policy.at("allowedUserSids"), artifacts = policy.at("cliArtifacts");
  if (!users.is_array() || users.empty() || users.size() > 64 || !artifacts.is_array() || artifacts.empty() || artifacts.size() > 32) fail("BROKER_ALLOWLIST");
  std::set<std::string> seen;
  for (const auto& user : users) {
    if (!user.is_string()) fail("BROKER_ALLOWLIST"); auto sid = user.get<std::string>(); PSID parsed = nullptr;
    if (sid.size() > 256 || !seen.insert(sid).second || !ConvertStringSidToSidW(wide(sid).c_str(),&parsed)) fail("BROKER_ALLOWLIST");
    LocalMemory release{parsed}; if (!IsValidSid(parsed)) fail("BROKER_ALLOWLIST");
  }
  seen.clear();
  for (const auto& item : artifacts) {
    require_keys(item,{"path","sha256"}); auto path = absolute_path(string_field(item,"path")); require_digest(string_field(item,"sha256"));
    std::wstring folded = path.native(); std::transform(folded.begin(),folded.end(),folded.begin(),[](wchar_t c){return static_cast<wchar_t>(towlower(c));});
    if (!seen.insert(narrow(folded)).second) fail("BROKER_ALLOWLIST");
  }
}

class Pipe {
 public:
  explicit Pipe(Handle handle, bool overlapped = false) : handle_(std::move(handle)), overlapped_(overlapped) {}
  HANDLE handle() const { return handle_.get(); }
  Json receive(DWORD timeout = IoTimeoutMs, HANDLE stop = nullptr) {
    std::array<std::uint8_t,4> header{}; transfer(false,header.data(),header.size(),timeout,stop);
    std::uint32_t size = (std::uint32_t(header[0])<<24)|(std::uint32_t(header[1])<<16)|(std::uint32_t(header[2])<<8)|header[3];
    if (!size || size > MaxFrame) fail("BROKER_FRAME");
    std::string body(size,'\0'); transfer(false,body.data(),body.size(),timeout,stop); return parse_json(body);
  }
  void send(const Json& json, DWORD timeout = IoTimeoutMs, HANDLE stop = nullptr) {
    std::string body = json.dump(); if (body.empty() || body.size() > MaxFrame) fail("BROKER_FRAME");
    std::array<std::uint8_t,4> header{}; auto n=static_cast<std::uint32_t>(body.size());
    for(int i=3;i>=0;--i){header[i]=static_cast<std::uint8_t>(n);n>>=8;}
    transfer(true,header.data(),header.size(),timeout,stop); transfer(true,body.data(),body.size(),timeout,stop);
  }
 private:
  void transfer(bool write, void* bytes, std::size_t count, DWORD timeout, HANDLE stop) {
    auto* data=static_cast<std::uint8_t*>(bytes); const ULONGLONG deadline=GetTickCount64()+timeout;
    while(count) {
      DWORD done=0; BOOL result=FALSE; OVERLAPPED op{}; Handle event;
      if(overlapped_){event.reset(CreateEventW(nullptr,TRUE,FALSE,nullptr));if(!event.valid())fail("BROKER_EVENT");op.hEvent=event.get();}
      result=write?WriteFile(handle_.get(),data,static_cast<DWORD>(count),&done,overlapped_?&op:nullptr):ReadFile(handle_.get(),data,static_cast<DWORD>(count),&done,overlapped_?&op:nullptr);
      if(!result && overlapped_ && GetLastError()==ERROR_IO_PENDING) {
        HANDLE waits[2]={event.get(),stop}; const auto now=GetTickCount64();
        DWORD waited=WaitForMultipleObjects(stop?2:1,waits,FALSE,now>=deadline?0:static_cast<DWORD>(deadline-now));
        if(waited!=WAIT_OBJECT_0){CancelIoEx(handle_.get(),&op);WaitForSingleObject(event.get(),INFINITE);fail("BROKER_IO_STOPPED");}
        result=GetOverlappedResult(handle_.get(),&op,&done,FALSE);
      }
      if(!result || !done) fail("BROKER_PIPE_CLOSED"); data+=done;count-=done;
    }
  }
  Handle handle_; bool overlapped_;
};

Handle connect_pipe(const std::wstring& name, bool impersonation = true) {
  if (!WaitNamedPipeW(name.c_str(), IoTimeoutMs)) fail("BROKER_PIPE_UNAVAILABLE");
  Handle pipe(CreateFileW(name.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,
    FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|(impersonation?SECURITY_IMPERSONATION:SECURITY_IDENTIFICATION),nullptr));
  if(!pipe.valid())fail("BROKER_PIPE_UNAVAILABLE");return pipe;
}

void verify_broker(HANDLE pipe) {
  ULONG pid=0;if(!GetNamedPipeServerProcessId(pipe,&pid)||!pid)fail("BROKER_PEER");
  Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid));if(!process.valid())fail("BROKER_PEER");
  HANDLE raw=nullptr;if(!OpenProcessToken(process.get(),TOKEN_QUERY,&raw))fail("BROKER_PEER");Handle token(raw);
  if(token_sid(token.get())!="S-1-5-18")fail("BROKER_PEER");
  const auto registered=registered_policy();const auto image=process_image(process.get());
  require_machine_path(image,false);
  if(!same_path(image,registered.executable)||sha256_file(image)!=registered.guardSha256)fail("BROKER_PEER");
}

class Filtering {
 public:
  Filtering(const fs::path& image,std::uint16_t proxyPort) {
    FWPM_SESSION0 session{};session.flags=FWPM_SESSION_FLAG_DYNAMIC;
    if(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&session,&engine_)!=ERROR_SUCCESS)fail("WFP_ENGINE");
    FWP_BYTE_BLOB* app=nullptr;
    try {
      if(BCryptGenRandom(nullptr,reinterpret_cast<PUCHAR>(&layer_),sizeof(layer_),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)fail("WFP_RANDOM");
      if(FwpmGetAppIdFromFileName0(image.c_str(),&app)!=ERROR_SUCCESS)fail("WFP_APPLICATION");
      if(FwpmTransactionBegin0(engine_,0)!=ERROR_SUCCESS)fail("WFP_TRANSACTION");
      FWPM_SUBLAYER0 sub{};sub.subLayerKey=layer_;sub.weight=0xffff;sub.displayData.name=const_cast<wchar_t*>(L"UnrealClaude owned CLI session");
      if(FwpmSubLayerAdd0(engine_,&sub,nullptr)!=ERROR_SUCCESS)fail("WFP_SUBLAYER");
      FWPM_FILTER_CONDITION0 application{};application.fieldKey=FWPM_CONDITION_ALE_APP_ID;application.matchType=FWP_MATCH_EQUAL;application.conditionValue.type=FWP_BYTE_BLOB_TYPE;application.conditionValue.byteBlob=app;
      FWPM_FILTER_CONDITION0 tcp{};tcp.fieldKey=FWPM_CONDITION_IP_PROTOCOL;tcp.matchType=FWP_MATCH_EQUAL;tcp.conditionValue.type=FWP_UINT8;tcp.conditionValue.uint8=IPPROTO_TCP;
      FWPM_FILTER_CONDITION0 address{};address.fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;address.matchType=FWP_MATCH_EQUAL;address.conditionValue.type=FWP_UINT32;address.conditionValue.uint32=0x7f000001;
      FWPM_FILTER_CONDITION0 port{};port.fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;port.matchType=FWP_MATCH_EQUAL;port.conditionValue.type=FWP_UINT16;port.conditionValue.uint16=proxyPort;
      add(FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_PERMIT,100,{application,tcp,address,port});
      add(FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWP_ACTION_BLOCK,1,{application});
      add(FWPM_LAYER_ALE_AUTH_CONNECT_V6,FWP_ACTION_BLOCK,1,{application});
      // Preserve native loopback OAuth callback listeners; no external listener is admitted.
      auto local=address;local.fieldKey=FWPM_CONDITION_IP_LOCAL_ADDRESS;
      add(FWPM_LAYER_ALE_AUTH_LISTEN_V4,FWP_ACTION_PERMIT,100,{application,local});
      add(FWPM_LAYER_ALE_AUTH_LISTEN_V4,FWP_ACTION_BLOCK,1,{application});
      FWP_BYTE_ARRAY16 ipv6Loopback{};ipv6Loopback.byteArray16[15]=1;
      auto remote6=address;remote6.conditionValue.type=FWP_BYTE_ARRAY16_TYPE;remote6.conditionValue.byteArray16=&ipv6Loopback;
      auto local6=remote6;local6.fieldKey=FWPM_CONDITION_IP_LOCAL_ADDRESS;
      add(FWPM_LAYER_ALE_AUTH_LISTEN_V6,FWP_ACTION_PERMIT,100,{application,local6});
      add(FWPM_LAYER_ALE_AUTH_LISTEN_V6,FWP_ACTION_BLOCK,1,{application});
      add(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,FWP_ACTION_PERMIT,100,{application,tcp,address,local});
      add(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,FWP_ACTION_BLOCK,1,{application});
      add(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,FWP_ACTION_PERMIT,100,{application,tcp,remote6,local6});
      add(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,FWP_ACTION_BLOCK,1,{application});
      if(FwpmTransactionCommit0(engine_)!=ERROR_SUCCESS)fail("WFP_COMMIT");
      FwpmFreeMemory0(reinterpret_cast<void**>(&app));
    } catch(...) {if(app)FwpmFreeMemory0(reinterpret_cast<void**>(&app));FwpmTransactionAbort0(engine_);FwpmEngineClose0(engine_);engine_=nullptr;throw;}
  }
  ~Filtering(){if(engine_)FwpmEngineClose0(engine_);}
  Filtering(const Filtering&)=delete;
 private:
  void add(const GUID& layer,FWP_ACTION_TYPE action,std::uint64_t weight,std::vector<FWPM_FILTER_CONDITION0> conditions){
    FWPM_FILTER0 filter{};filter.layerKey=layer;filter.subLayerKey=layer_;filter.action.type=action;
    filter.displayData.name=const_cast<wchar_t*>(L"UnrealClaude exact image network admission");
    filter.weight.type=FWP_UINT64;filter.weight.uint64=&weight;filter.numFilterConditions=static_cast<UINT32>(conditions.size());filter.filterCondition=conditions.data();
    if(FwpmFilterAdd0(engine_,&filter,nullptr,nullptr)!=ERROR_SUCCESS)fail("WFP_FILTER");
  }
  HANDLE engine_=nullptr;GUID layer_{};
};

Handle make_job() {
  Handle job(CreateJobObjectW(nullptr,nullptr));if(!job.valid())fail("WINDOWS_JOB");
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if(!SetInformationJobObject(job.get(),JobObjectExtendedLimitInformation,&limits,sizeof(limits)))fail("WINDOWS_JOB");
  return job;
}

bool peer_in_job(std::uint16_t clientPort,std::uint16_t proxyPort,HANDLE job) {
  DWORD size=0;const auto first=GetExtendedTcpTable(nullptr,&size,FALSE,AF_INET,TCP_TABLE_OWNER_PID_ALL,0);
  if(first!=ERROR_INSUFFICIENT_BUFFER||size<sizeof(DWORD)||size>16*1024*1024)return false;
  std::vector<std::uint8_t> memory(size);
  if(GetExtendedTcpTable(memory.data(),&size,FALSE,AF_INET,TCP_TABLE_OWNER_PID_ALL,0)!=NO_ERROR)return false;
  const auto* table=reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(memory.data());
  if(size<sizeof(DWORD)||table->dwNumEntries>(size-sizeof(DWORD))/sizeof(MIB_TCPROW_OWNER_PID))return false;
  for(DWORD i=0;i<table->dwNumEntries;++i){const auto& row=table->table[i];
    if(row.dwState!=MIB_TCP_STATE_ESTAB||row.dwLocalAddr!=htonl(INADDR_LOOPBACK)||row.dwRemoteAddr!=htonl(INADDR_LOOPBACK)||
      ntohs(static_cast<u_short>(row.dwLocalPort))!=clientPort||ntohs(static_cast<u_short>(row.dwRemotePort))!=proxyPort)continue;
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,row.dwOwningPid));BOOL belongs=FALSE;
    return process.valid()&&WaitForSingleObject(process.get(),0)==WAIT_TIMEOUT&&IsProcessInJob(process.get(),job,&belongs)&&belongs;
  }
  return false;
}

struct Impersonation {
  bool active=false;
  explicit Impersonation(HANDLE pipe){if(!ImpersonateNamedPipeClient(pipe))fail("BROKER_IMPERSONATION");active=true;}
  void revert(){if(active){if(!RevertToSelf())std::terminate();active=false;}}
  ~Impersonation(){revert();}
};

Handle primary_from_client(HANDLE pipe,const std::string& expectedSid) {
  Impersonation impersonation(pipe);HANDLE raw=nullptr;
  if(!OpenThreadToken(GetCurrentThread(),TOKEN_QUERY|TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY,TRUE,&raw))fail("BROKER_CLIENT_TOKEN");Handle token(raw);
  if(token_sid(token.get())!=expectedSid)fail("BROKER_CLIENT_TOKEN");
  DWORD session=0,returned=0;
  if(!GetTokenInformation(token.get(),TokenSessionId,&session,sizeof(session),&returned)||session==0)fail("BROKER_INTERACTIVE_SESSION");
  HANDLE primary=nullptr;
  if(!DuplicateTokenEx(token.get(),TOKEN_ALL_ACCESS,nullptr,SecurityImpersonation,TokenPrimary,&primary))fail("BROKER_PRIMARY_TOKEN");
  return Handle(primary);
}

struct AttributeList {
  std::vector<std::uint8_t> storage;
  LPPROC_THREAD_ATTRIBUTE_LIST value=nullptr;
  DWORD64 mitigations=PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON|
    PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON|PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON;
  HANDLE assignedJob=nullptr;
  AttributeList(const std::array<HANDLE,3>* handles,HANDLE job):assignedJob(job) {
    const DWORD count=1+(handles?1:0)+(job?1:0);
    SIZE_T size=0;InitializeProcThreadAttributeList(nullptr,count,0,&size);if(!size)fail("WINDOWS_PROCESS_ATTRIBUTES");storage.resize(size);
    auto* list=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if(!InitializeProcThreadAttributeList(list,count,0,&size))fail("WINDOWS_PROCESS_ATTRIBUTES");value=list;
    try{
      if(!UpdateProcThreadAttribute(value,0,PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,&mitigations,sizeof(mitigations),nullptr,nullptr)||
        (handles&&!UpdateProcThreadAttribute(value,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,const_cast<HANDLE*>(handles->data()),sizeof(*handles),nullptr,nullptr))||
        (job&&!UpdateProcThreadAttribute(value,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&assignedJob,sizeof(assignedJob),nullptr,nullptr)))fail("WINDOWS_PROCESS_ATTRIBUTES");
    }catch(...){DeleteProcThreadAttributeList(value);value=nullptr;throw;}
  }
  ~AttributeList(){if(value)DeleteProcThreadAttributeList(value);}
};

struct Child {
  Handle process,thread;DWORD pid=0,tid=0;
};

Child create_child(const fs::path& executable,const std::vector<std::string>& argv,const fs::path& cwd,
  const std::map<std::string,std::string>& env,const std::array<HANDLE,3>* stdio,HANDLE primary=nullptr,HANDLE job=nullptr) {
  auto command=command_line(executable,argv);auto environment=environment_block(env);PROCESS_INFORMATION process{};
  STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(startup);
  AttributeList attributes(stdio,job);startup.lpAttributeList=attributes.value;
  DWORD flags=CREATE_SUSPENDED|CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT;
  if(primary)startup.StartupInfo.lpDesktop=const_cast<wchar_t*>(L"winsta0\\default");
  if(stdio){
    startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;startup.StartupInfo.hStdInput=(*stdio)[0];startup.StartupInfo.hStdOutput=(*stdio)[1];startup.StartupInfo.hStdError=(*stdio)[2];}
  const BOOL ok=primary?CreateProcessAsUserW(primary,executable.c_str(),command.data(),nullptr,nullptr,stdio?TRUE:FALSE,flags,environment.data(),cwd.c_str(),&startup.StartupInfo,&process):
    CreateProcessW(executable.c_str(),command.data(),nullptr,nullptr,stdio?TRUE:FALSE,flags,environment.data(),cwd.c_str(),&startup.StartupInfo,&process);
  SecureZeroMemory(environment.data(),environment.size()*sizeof(wchar_t));
  if(!ok)fail("WINDOWS_CHILD_CREATE");
  return {Handle(process.hProcess),Handle(process.hThread),process.dwProcessId,process.dwThreadId};
}

bool proxy_owned_by(DWORD pid,std::uint16_t port) {
  DWORD size=0;if(GetExtendedTcpTable(nullptr,&size,FALSE,AF_INET,TCP_TABLE_OWNER_PID_LISTENER,0)!=ERROR_INSUFFICIENT_BUFFER||size>16*1024*1024)return false;
  std::vector<std::uint8_t> data(size);if(GetExtendedTcpTable(data.data(),&size,FALSE,AF_INET,TCP_TABLE_OWNER_PID_LISTENER,0)!=NO_ERROR)return false;
  const auto* table=reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(data.data());
  if(size<sizeof(DWORD)||table->dwNumEntries>(size-sizeof(DWORD))/sizeof(MIB_TCPROW_OWNER_PID))return false;
  for(DWORD i=0;i<table->dwNumEntries;++i){const auto& row=table->table[i];
    if(row.dwState==MIB_TCP_STATE_LISTEN&&row.dwOwningPid==pid&&row.dwLocalAddr==htonl(INADDR_LOOPBACK)&&ntohs(static_cast<u_short>(row.dwLocalPort))==port)return true;}
  return false;
}

Handle server_pipe(const std::wstring& name,Security& security,DWORD instances,bool first) {
  Handle pipe(CreateNamedPipeW(name.c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED|(first?FILE_FLAG_FIRST_PIPE_INSTANCE:0),
    PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT|PIPE_REJECT_REMOTE_CLIENTS,instances,static_cast<DWORD>(MaxFrame+4),static_cast<DWORD>(MaxFrame+4),IoTimeoutMs,&security.attributes));
  if(!pipe.valid())fail("BROKER_LISTENER");return pipe;
}

bool connect_server(HANDLE pipe,HANDLE stop,DWORD timeout) {
  Handle event(CreateEventW(nullptr,TRUE,FALSE,nullptr));if(!event.valid())fail("BROKER_EVENT");OVERLAPPED op{};op.hEvent=event.get();
  if(ConnectNamedPipe(pipe,&op))return true;
  const DWORD error=GetLastError();if(error==ERROR_PIPE_CONNECTED)return true;if(error!=ERROR_IO_PENDING)fail("BROKER_CONNECT");
  HANDLE waits[2]={event.get(),stop};DWORD result=WaitForMultipleObjects(stop?2:1,waits,FALSE,timeout);
  if(result!=WAIT_OBJECT_0){CancelIoEx(pipe,&op);WaitForSingleObject(event.get(),INFINITE);return false;}
  DWORD transferred=0;if(!GetOverlappedResult(pipe,&op,&transferred,FALSE))fail("BROKER_CONNECT");return true;
}

void verify_client_image(HANDLE process,const std::string& expectedDigest) {
  const auto image=process_image(process);require_protected_path(image,false);auto file=locked_file(image);
  if(hash_handle(file.get())!=expectedDigest)fail("BROKER_CLIENT_IMAGE");
}

int confined_worker(const std::wstring& name) {
  if(name.rfind(L"\\\\.\\pipe\\KI.UnrealClaude.Run.",0)!=0 || name.size()>128)fail("BROKER_WORKER_PIPE");
  Pipe pipe(connect_pipe(name),true);verify_broker(pipe.handle());pipe.send(Json{{"op","worker"},{"pid",GetCurrentProcessId()}});
  const Json message=pipe.receive();require_keys(message,{"op","boot","image","stdio","proxyPort"});
  if(string_field(message,"op")!="start")fail("BROKER_WORKER_FRAME");
  const auto& boot=message.at("boot");validate_boot(boot);
  const auto image=absolute_path(string_field(message,"image"));require_machine_path(image,false);
  if(sha256_file(image)!=string_field(boot,"executableSha256"))fail("BROKER_WORKER_IMAGE");
  if(!message.at("stdio").is_array()||message.at("stdio").size()!=3||!message.at("proxyPort").is_number_unsigned())fail("BROKER_WORKER_HANDLES");
  auto port=bounded_unsigned(message,"proxyPort",1,65535);
  std::array<HANDLE,3> handles{};std::vector<Handle> owned;
  for(std::size_t i=0;i<handles.size();++i){if(!message.at("stdio")[i].is_number_unsigned())fail("BROKER_WORKER_HANDLES");
    auto value=message.at("stdio")[i].get<std::uint64_t>();if(!value||value>static_cast<std::uint64_t>(UINTPTR_MAX))fail("BROKER_WORKER_HANDLES");
    handles[i]=reinterpret_cast<HANDLE>(static_cast<uintptr_t>(value));DWORD flags=0;
    if(!GetHandleInformation(handles[i],&flags)||!(flags&HANDLE_FLAG_INHERIT)||GetFileType(handles[i])==FILE_TYPE_UNKNOWN)fail("BROKER_WORKER_HANDLES");
    owned.emplace_back(handles[i]);}
  auto env=boot_environment(boot);enforce_transport_environment(env,static_cast<std::uint16_t>(port));
  const auto cwd=absolute_path(string_field(boot,"cwd"));
  Child child=create_child(image,client_arguments(boot,env),cwd,env,&handles);
  try {
    pipe.send(Json{{"op","spawned"},{"pid",child.pid},{"tid",child.tid}});
    const auto resumed=pipe.receive();require_keys(resumed,{"op"});if(string_field(resumed,"op")!="resumed")fail("BROKER_WORKER_RESUME");
    child.thread.reset();owned.clear();
    if(WaitForSingleObject(child.process.get(),INFINITE)!=WAIT_OBJECT_0)fail("BROKER_WORKER_WAIT");
    DWORD code=1;if(!GetExitCodeProcess(child.process.get(),&code))fail("BROKER_WORKER_EXIT");return static_cast<int>(code);
  }catch(...){TerminateProcess(child.process.get(),1);WaitForSingleObject(child.process.get(),IoTimeoutMs);throw;}
}

struct BrokerSession {
  Handle job,worker,cli,image;
  std::unique_ptr<Filtering> filter;
  fs::path directory;
  void stop()noexcept{
    if(job.valid())TerminateJobObject(job.get(),1);
    job.reset();
    if(worker.valid())WaitForSingleObject(worker.get(),IoTimeoutMs);
    if(cli.valid())WaitForSingleObject(cli.get(),IoTimeoutMs);
    worker.reset();cli.reset();filter.reset();image.reset();
    if(!directory.empty()){DeleteFileW((directory/L"client.exe").c_str());RemoveDirectoryW(directory.c_str());directory.clear();}
  }
  ~BrokerSession(){stop();}
};

void serve_client(Pipe& pipe,const Json& policy,const RegisteredPolicy& registered,HANDLE stop) {
  const Json request=pipe.receive(IoTimeoutMs,stop);require_keys(request,{"op","boot","proxyPort"});
  if(string_field(request,"op")!="launch"||!request.at("proxyPort").is_number_unsigned())fail("BROKER_REQUEST");
  const auto& boot=request.at("boot");validate_boot(boot);
  const auto suppliedPort=bounded_unsigned(request,"proxyPort",1,65535);
  const auto port=static_cast<std::uint16_t>(suppliedPort);
  ULONG clientPid=0;if(!GetNamedPipeClientProcessId(pipe.handle(),&clientPid)||!clientPid)fail("BROKER_CLIENT");
  Handle client(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,clientPid));if(!client.valid())fail("BROKER_CLIENT");
  HANDLE rawToken=nullptr;if(!OpenProcessToken(client.get(),TOKEN_QUERY,&rawToken))fail("BROKER_CLIENT");Handle clientToken(rawToken);
  const std::string sid=token_sid(clientToken.get());
  if(std::find(policy.at("allowedUserSids").begin(),policy.at("allowedUserSids").end(),Json(sid))==policy.at("allowedUserSids").end())fail("BROKER_PRINCIPAL");
  auto primary=primary_from_client(pipe.handle(),sid);
  const auto source=absolute_path(string_field(boot,"executable"));const auto digest=string_field(boot,"executableSha256");
  bool admitted=false;for(const auto& artifact:policy.at("cliArtifacts"))if(same_path(source,absolute_path(string_field(artifact,"path")))&&digest==string_field(artifact,"sha256"))admitted=true;
  if(!admitted||!proxy_owned_by(clientPid,port))fail("BROKER_ARTIFACT");
  Handle sourceFile;
  {
    Impersonation impersonation(pipe.handle());verify_client_image(client.get(),registered.guardSha256);
    require_protected_path(source,false);sourceFile=locked_file(source);
    if(hash_handle(sourceFile.get())!=digest)fail("BROKER_ARTIFACT");
  }
  const auto root=machine_root();require_machine_path(root,true);
  BrokerSession session;session.directory=root/fs::u8path("run-"+random_id());
  Security security(L"O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;"+wide(sid)+L")");
  if(!CreateDirectoryW(session.directory.c_str(),&security.attributes))fail("BROKER_RUN_DIRECTORY");
  const auto image=session.directory/L"client.exe";copy_locked(sourceFile.get(),image,security);sourceFile.reset();
  session.image=locked_file(image);if(hash_handle(session.image.get())!=digest)fail("BROKER_COPIED_ARTIFACT");
  session.job=make_job();session.filter=std::make_unique<Filtering>(image,port);
  const std::wstring runPipe=L"\\\\.\\pipe\\KI.UnrealClaude.Run."+wide(random_id());
  Security workerAccess(L"O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;"+wide(sid)+L")");
  Pipe workerPipe(server_pipe(runPipe,workerAccess,1,true),true);
  const auto workerEnv=clean_environment(boot_environment(boot));
  Child worker=create_child(registered.executable,{"--windows-confined-worker",narrow(runPipe)},registered.executable.parent_path(),workerEnv,nullptr,primary.get(),session.job.get());
  session.worker=std::move(worker.process);
  BOOL workerInJob=FALSE;
  if(!IsProcessInJob(session.worker.get(),session.job.get(),&workerInJob)||!workerInJob)fail("BROKER_WORKER_JOB");
  if(ResumeThread(worker.thread.get())!=1)fail("BROKER_WORKER_START");worker.thread.reset();
  if(!connect_server(workerPipe.handle(),stop,IoTimeoutMs))fail("BROKER_WORKER_CONNECT");
  ULONG workerPeer=0;if(!GetNamedPipeClientProcessId(workerPipe.handle(),&workerPeer)||workerPeer!=worker.pid)fail("BROKER_WORKER_PEER");
  auto hello=workerPipe.receive(IoTimeoutMs,stop);require_keys(hello,{"op","pid"});
  if(string_field(hello,"op")!="worker"||hello.at("pid")!=worker.pid)fail("BROKER_WORKER_PEER");
  pipe.send(Json{{"op","attach"},{"workerPid",worker.pid}},IoTimeoutMs,stop);
  const auto attach=pipe.receive(IoTimeoutMs,stop);require_keys(attach,{"op","stdio"});
  if(string_field(attach,"op")!="attached"||!attach.at("stdio").is_array()||attach.at("stdio").size()!=3)fail("BROKER_ATTACH");
  workerPipe.send(Json{{"op","start"},{"boot",boot},{"image",image.u8string()},{"stdio",attach.at("stdio")},{"proxyPort",port}},IoTimeoutMs,stop);
  const auto spawned=workerPipe.receive(IoTimeoutMs,stop);require_keys(spawned,{"op","pid","tid"});
  if(string_field(spawned,"op")!="spawned"||!spawned.at("pid").is_number_unsigned()||!spawned.at("tid").is_number_unsigned())fail("BROKER_SPAWNED");
  const auto cliPid=static_cast<DWORD>(bounded_unsigned(spawned,"pid",1,MAXDWORD)),cliTid=static_cast<DWORD>(bounded_unsigned(spawned,"tid",1,MAXDWORD));
  session.cli.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,cliPid));BOOL belongs=FALSE;
  if(!session.cli.valid()||!IsProcessInJob(session.cli.get(),session.job.get(),&belongs)||!belongs||!same_path(process_image(session.cli.get()),image))fail("BROKER_CHILD_JOB");
  HANDLE cliRawToken=nullptr;if(!OpenProcessToken(session.cli.get(),TOKEN_QUERY,&cliRawToken))fail("BROKER_CHILD_TOKEN");Handle cliToken(cliRawToken);
  if(token_sid(cliToken.get())!=sid)fail("BROKER_CHILD_TOKEN");
  Handle cliThread(OpenThread(THREAD_SUSPEND_RESUME|THREAD_QUERY_LIMITED_INFORMATION,FALSE,cliTid));
  if(!cliThread.valid()||GetProcessIdOfThread(cliThread.get())!=cliPid)fail("BROKER_CHILD_THREAD");
  if(registered_policy().epoch!=registered.epoch||WaitForSingleObject(client.get(),0)!=WAIT_TIMEOUT||ResumeThread(cliThread.get())!=1)fail("BROKER_CHILD_RESUME");
  workerPipe.send(Json{{"op","resumed"}},IoTimeoutMs,stop);
  pipe.send(Json{{"op","running"},{"pid",cliPid},{"workerPid",worker.pid},{"securityEpoch",policy.at("securityEpoch")}},IoTimeoutMs,stop);
  const auto deadline=GetTickCount64()+policy.at("maxSessionSeconds").get<unsigned>()*1000ULL;
  for(;;){
    if(WaitForSingleObject(stop,0)==WAIT_OBJECT_0||WaitForSingleObject(client.get(),0)!=WAIT_TIMEOUT||GetTickCount64()>=deadline||registered_policy().epoch!=registered.epoch)fail("BROKER_SESSION_ENDED");
    const auto command=pipe.receive(IoTimeoutMs,stop);const auto op=string_field(command,"op",32);
    if(op=="stop"){require_keys(command,{"op"});session.stop();pipe.send(Json{{"op","stopped"}});return;}
    const auto workerState=WaitForSingleObject(session.worker.get(),0);if(workerState!=WAIT_TIMEOUT&&workerState!=WAIT_OBJECT_0)fail("BROKER_WORKER_STATE");
    if(workerState==WAIT_OBJECT_0){DWORD code=1;if(!GetExitCodeProcess(session.worker.get(),&code))fail("BROKER_WORKER_EXIT");session.stop();pipe.send(Json{{"op","exited"},{"code",code}});return;}
    if(op=="status"){require_keys(command,{"op"});pipe.send(Json{{"op","running"}});}
    else if(op=="peer"){
      require_keys(command,{"op","clientPort"});if(!command.at("clientPort").is_number_unsigned())fail("BROKER_PEER_QUERY");
      const auto clientPort=bounded_unsigned(command,"clientPort",1,65535);
      pipe.send(Json{{"op","peer"},{"allowed",peer_in_job(static_cast<std::uint16_t>(clientPort),port,session.job.get())}});
    }else fail("BROKER_COMMAND");
  }
}

SERVICE_STATUS_HANDLE ServiceStatusHandle=nullptr;
HANDLE ServiceStop=nullptr;
std::mutex ServiceStateMutex;
RegisteredPolicy ServicePolicy;

void service_stop_handle(HANDLE value){std::lock_guard<std::mutex> lock(ServiceStateMutex);ServiceStop=value;}

void service_status(DWORD state,DWORD error=NO_ERROR) {
  SERVICE_STATUS status{};status.dwServiceType=SERVICE_WIN32_OWN_PROCESS;status.dwCurrentState=state;
  status.dwControlsAccepted=state==SERVICE_RUNNING?SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN:0;
  status.dwWin32ExitCode=error;status.dwWaitHint=state==SERVICE_START_PENDING||state==SERVICE_STOP_PENDING?10000:0;
  if(ServiceStatusHandle)SetServiceStatus(ServiceStatusHandle,&status);
}

DWORD WINAPI service_control(DWORD control,DWORD,void*,void*) {
  if(control==SERVICE_CONTROL_STOP||control==SERVICE_CONTROL_SHUTDOWN){service_status(SERVICE_STOP_PENDING);std::lock_guard<std::mutex> lock(ServiceStateMutex);if(ServiceStop)SetEvent(ServiceStop);return NO_ERROR;}
  return control==SERVICE_CONTROL_INTERROGATE?NO_ERROR:ERROR_CALL_NOT_IMPLEMENTED;
}

void WINAPI service_main(DWORD,wchar_t**) {
  ServiceStatusHandle=RegisterServiceCtrlHandlerExW(ServiceName,service_control,nullptr);if(!ServiceStatusHandle)return;
  service_status(SERVICE_START_PENDING);Handle stop(CreateEventW(nullptr,TRUE,FALSE,nullptr));service_stop_handle(stop.get());
  std::vector<std::thread> workers;
  try {
    if(!stop.valid())fail("BROKER_EVENT");
    const auto registered=registered_policy();
    if(registered.epoch!=ServicePolicy.epoch||registered.configSha256!=ServicePolicy.configSha256||registered.guardSha256!=ServicePolicy.guardSha256||
      !same_path(registered.config,ServicePolicy.config)||!same_path(self_image(),registered.executable))fail("BROKER_ACTIVATION");
    require_machine_path(registered.config,false);require_machine_path(registered.executable,false);
    if(sha256_file(registered.executable)!=registered.guardSha256)fail("BROKER_BINARY_PIN");
    const auto policy=pinned_json(registered.config,registered.configSha256);validate_policy(policy);
    if(epoch_value(policy)!=registered.epoch||string_field(policy,"guardSha256")!=registered.guardSha256)fail("BROKER_POLICY_PIN");
    Security access(L"O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");
    const auto count=policy.at("maxSessions").get<unsigned>();std::vector<std::unique_ptr<Pipe>> pipes;
    for(unsigned i=0;i<count;++i)pipes.push_back(std::make_unique<Pipe>(server_pipe(BrokerPipe,access,count,i==0),true));
    try {
      for(auto& item:pipes){Pipe* pipe=item.get();workers.emplace_back([&,pipe]{
        while(WaitForSingleObject(stop.get(),0)!=WAIT_OBJECT_0){
          try{if(!connect_server(pipe->handle(),stop.get(),INFINITE))break;serve_client(*pipe,policy,registered,stop.get());}
          catch(...){try{pipe->send(Json{{"op","error"},{"code","CONFINEMENT_REJECTED"}},1000,stop.get());}catch(...) {}}
          DisconnectNamedPipe(pipe->handle());
        }
      });}
      service_status(SERVICE_RUNNING);WaitForSingleObject(stop.get(),INFINITE);
      for(auto& thread:workers)thread.join();workers.clear();
    } catch(...) {SetEvent(stop.get());for(auto& thread:workers)if(thread.joinable())thread.join();workers.clear();throw;}
    service_stop_handle(nullptr);service_status(SERVICE_STOPPED);
  }catch(...){if(stop.valid())SetEvent(stop.get());for(auto& thread:workers)if(thread.joinable())thread.join();service_stop_handle(nullptr);service_status(SERVICE_STOPPED,ERROR_SERVICE_SPECIFIC_ERROR);}
}

void require_elevated_admin() {
  auto token=current_token();TOKEN_ELEVATION elevation{};DWORD returned=0;
  if(!GetTokenInformation(token.get(),TokenElevation,&elevation,sizeof(elevation),&returned)||!elevation.TokenIsElevated)fail("BROKER_INSTALL_REQUIRES_OWNER_ADMIN");
  BYTE admins[SECURITY_MAX_SID_SIZE];DWORD size=sizeof(admins);BOOL member=FALSE;
  if(!CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,admins,&size)||!CheckTokenMembership(nullptr,admins,&member)||!member)fail("BROKER_INSTALL_REQUIRES_OWNER_ADMIN");
}

void set_registry_string(HKEY key,const wchar_t* name,const std::wstring& value) {
  if(RegSetValueExW(key,name,0,REG_SZ,reinterpret_cast<const BYTE*>(value.c_str()),static_cast<DWORD>((value.size()+1)*sizeof(wchar_t)))!=ERROR_SUCCESS)fail("BROKER_ENROLLMENT_WRITE");
}

bool service_configuration_matches(SC_HANDLE service,const std::wstring& command) {
  DWORD size=0;QueryServiceConfigW(service,nullptr,0,&size);if(!size||size>65536)return false;
  std::vector<std::uint8_t> storage(size);auto* config=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(storage.data());
  if(!QueryServiceConfigW(service,config,size,&size)||!config->lpBinaryPathName||!config->lpServiceStartName)return false;
  return config->dwServiceType==SERVICE_WIN32_OWN_PROCESS&&command==config->lpBinaryPathName&&
    (_wcsicmp(config->lpServiceStartName,L"LocalSystem")==0||_wcsicmp(config->lpServiceStartName,L"NT AUTHORITY\\SYSTEM")==0);
}

int install_service(const fs::path& configFile,const std::string& configDigest,const std::string& guardDigest) {
  require_elevated_admin();require_digest(configDigest);require_digest(guardDigest);require_protected_path(configFile,false);
  auto source=locked_file(self_image());if(hash_handle(source.get())!=guardDigest)fail("BROKER_INSTALL_BINARY_PIN");
  const auto policy=pinned_json(configFile,configDigest);validate_policy(policy);
  if(string_field(policy,"guardSha256")!=guardDigest)fail("BROKER_INSTALL_POLICY_PIN");
  const auto root=machine_root();Security security(L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)");
  if(!CreateDirectoryW(root.c_str(),&security.attributes)&&GetLastError()!=ERROR_ALREADY_EXISTS)fail("BROKER_INSTALL_DIRECTORY");require_machine_path(root,true);
  // An exclusive machine-owned file lease serializes epoch publication, including
  // concurrent elevated installers, and releases automatically after a process crash.
  Security lockSecurity(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)");
  Handle enrollmentLock(CreateFileW((root/L"enrollment.lock").c_str(),GENERIC_READ|GENERIC_WRITE,0,&lockSecurity.attributes,OPEN_ALWAYS,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
  BY_HANDLE_FILE_INFORMATION lockInfo{};
  if(!enrollmentLock.valid()||!GetFileInformationByHandle(enrollmentLock.get(),&lockInfo)||
    (lockInfo.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))||lockInfo.nNumberOfLinks!=1)fail("BROKER_INSTALL_BUSY");
  const auto epoch=epoch_value(policy);bool hadPolicy=false;RegisteredPolicy previous;
  HKEY existing=nullptr;
  const auto opened=RegOpenKeyExW(HKEY_LOCAL_MACHINE,RegistryPath,0,KEY_QUERY_VALUE|READ_CONTROL|KEY_WOW64_64KEY,&existing);
  if(opened==ERROR_SUCCESS){
    try{require_machine_registry(existing);DWORD size=0;const auto present=RegQueryValueExW(existing,L"Enrollment",nullptr,nullptr,nullptr,&size);
      if(present!=ERROR_SUCCESS&&present!=ERROR_FILE_NOT_FOUND)fail("BROKER_REGISTRY");hadPolicy=present==ERROR_SUCCESS;RegCloseKey(existing);existing=nullptr;
    }catch(...){if(existing)RegCloseKey(existing);throw;}
    if(hadPolicy){previous=registered_policy();if(epoch<previous.epoch||(epoch==previous.epoch&&(configDigest!=previous.configSha256||guardDigest!=previous.guardSha256)))fail("BROKER_EPOCH_ROLLBACK");}
  }else if(opened!=ERROR_FILE_NOT_FOUND&&opened!=ERROR_PATH_NOT_FOUND)fail("BROKER_REGISTRY");
  const auto generation=root/fs::u8path("epoch-"+std::to_string(epoch)+"-"+configDigest);
  if(!CreateDirectoryW(generation.c_str(),&security.attributes)&&GetLastError()!=ERROR_ALREADY_EXISTS)fail("BROKER_INSTALL_DIRECTORY");require_machine_path(generation,true);
  const auto executable=generation/L"ki-unreal-confinement.exe",config=generation/L"broker-policy.json";
  publish_artifact(source.get(),executable,guardDigest,security);
  require_machine_path(executable,false);if(sha256_file(executable)!=guardDigest)fail("BROKER_INSTALL_BINARY_PIN");
  auto policySource=locked_file(configFile);if(hash_handle(policySource.get())!=configDigest)fail("BROKER_INSTALL_POLICY_PIN");
  publish_artifact(policySource.get(),config,configDigest,security);
  require_machine_path(config,false);if(sha256_file(config)!=configDigest)fail("BROKER_INSTALL_POLICY_PIN");
  const std::wstring arguments=command_line(executable,{"--windows-broker-service",config.u8string(),configDigest,guardDigest,std::to_string(epoch)});
  SC_HANDLE manager=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT|SC_MANAGER_CREATE_SERVICE);if(!manager)fail("BROKER_SERVICE_MANAGER");
  SC_HANDLE service=CreateServiceW(manager,ServiceName,L"UnrealClaude local process confinement",SERVICE_CHANGE_CONFIG|SERVICE_QUERY_CONFIG,
    SERVICE_WIN32_OWN_PROCESS,SERVICE_DEMAND_START,SERVICE_ERROR_NORMAL,arguments.c_str(),nullptr,nullptr,nullptr,nullptr,nullptr);
  if(!service&&GetLastError()==ERROR_SERVICE_EXISTS){service=OpenServiceW(manager,ServiceName,SERVICE_CHANGE_CONFIG|SERVICE_QUERY_CONFIG);
    if(service&&((!hadPolicy&&!service_configuration_matches(service,arguments))||
      (hadPolicy&&!ChangeServiceConfigW(service,SERVICE_NO_CHANGE,SERVICE_DEMAND_START,SERVICE_NO_CHANGE,arguments.c_str(),nullptr,nullptr,nullptr,L"LocalSystem",nullptr,nullptr)))){CloseServiceHandle(service);service=nullptr;}}
  if(!service){CloseServiceHandle(manager);fail("BROKER_SERVICE_INSTALL");}CloseServiceHandle(service);CloseServiceHandle(manager);
  HKEY key=nullptr;DWORD disposition=0;
  if(RegCreateKeyExW(HKEY_LOCAL_MACHINE,RegistryPath,0,nullptr,REG_OPTION_NON_VOLATILE,KEY_SET_VALUE|READ_CONTROL|WRITE_DAC|WRITE_OWNER|KEY_WOW64_64KEY,&security.attributes,&key,&disposition)!=ERROR_SUCCESS)fail("BROKER_ENROLLMENT_WRITE");
  try{
    PSID owner=nullptr;PACL acl=nullptr;BOOL ownerDefault=FALSE,present=FALSE,aclDefault=FALSE;
    if(!GetSecurityDescriptorOwner(security.descriptor,&owner,&ownerDefault)||!GetSecurityDescriptorDacl(security.descriptor,&present,&acl,&aclDefault)||!present||!owner||!acl||
      SetSecurityInfo(key,SE_REGISTRY_KEY,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,owner,nullptr,acl,nullptr)!=ERROR_SUCCESS)fail("BROKER_REGISTRY_CUSTODY");
    require_machine_registry(key);
    const Json enrollment{{"schema","ki.unreal.windows-broker-enrollment.v1"},{"configFile",config.u8string()},{"guardFile",executable.u8string()},
      {"configSha256",configDigest},{"guardSha256",guardDigest},{"securityEpoch",std::to_string(epoch)}};
    set_registry_string(key,L"Enrollment",wide(enrollment.dump()));
    if(RegFlushKey(key)!=ERROR_SUCCESS)fail("BROKER_ENROLLMENT_WRITE");
    RegCloseKey(key);
  }catch(...){RegCloseKey(key);throw;}
  // Installation stages enrollment; starting/restarting remains an owner action.
  return 0;
}

struct Winsock {
  Winsock(){WSADATA data{};if(WSAStartup(MAKEWORD(2,2),&data)!=0)fail("WINDOWS_SOCKETS");}
  ~Winsock(){WSACleanup();}
};

struct Socket {
  SOCKET value=INVALID_SOCKET;
  Socket()=default;
  explicit Socket(SOCKET socket):value(socket){}
  ~Socket(){reset();}
  Socket(const Socket&)=delete;Socket& operator=(const Socket&)=delete;
  Socket(Socket&& other)noexcept:value(other.value){other.value=INVALID_SOCKET;}
  Socket& operator=(Socket&& other)noexcept{if(this!=&other){reset();value=other.value;other.value=INVALID_SOCKET;}return *this;}
  void reset(){if(value!=INVALID_SOCKET){shutdown(value,SD_BOTH);closesocket(value);value=INVALID_SOCKET;}}
};

void nonblocking_socket(SOCKET socket) {
  u_long enabled=1;
  if(!SetHandleInformation(reinterpret_cast<HANDLE>(socket),HANDLE_FLAG_INHERIT,0)||ioctlsocket(socket,FIONBIO,&enabled)!=0)fail("WINDOWS_SOCKET_MODE");
}

Socket loopback_proxy(std::uint16_t& port) {
  Socket listener(WSASocketW(AF_INET,SOCK_STREAM,IPPROTO_TCP,nullptr,0,WSA_FLAG_NO_HANDLE_INHERIT));
  if(listener.value==INVALID_SOCKET)fail("WINDOWS_PROXY_SOCKET");
  const BOOL exclusive=TRUE;
  if(setsockopt(listener.value,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,reinterpret_cast<const char*>(&exclusive),sizeof(exclusive))!=0)fail("WINDOWS_PROXY_EXCLUSIVE");
  sockaddr_in address{};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
  if(bind(listener.value,reinterpret_cast<const sockaddr*>(&address),sizeof(address))!=0||listen(listener.value,static_cast<int>(MaxChannels))!=0)fail("WINDOWS_PROXY_BIND");
  int length=sizeof(address);
  if(getsockname(listener.value,reinterpret_cast<sockaddr*>(&address),&length)!=0||length!=sizeof(address)||address.sin_addr.s_addr!=htonl(INADDR_LOOPBACK))fail("WINDOWS_PROXY_ADDRESS");
  port=ntohs(address.sin_port);if(!port)fail("WINDOWS_PROXY_PORT");nonblocking_socket(listener.value);return listener;
}

class ControlOutput {
 public:
  explicit ControlOutput(Control& control):control_(control),thread_([this]{run();}){}
  ~ControlOutput(){abort();}
  bool has_capacity(std::size_t payload=MaxFrame) {
    std::lock_guard<std::mutex> lock(mutex_);
    return !failed_&&!closing_&&!aborted_&&queue_.size()<512-MaxChannels-4&&buffered_+payload+9<=4*1024*1024-MaxFrame;
  }
  bool failed(){std::lock_guard<std::mutex> lock(mutex_);return failed_;}
  void send(Frame frame) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(failed_||closing_||aborted_||frame.data.size()>MaxFrame||queue_.size()>=512||buffered_+frame.data.size()+9>4*1024*1024)fail("CONTROL_OUTPUT_BOUNDS");
    buffered_+=frame.data.size()+9;queue_.push_back(std::move(frame));changed_.notify_one();
  }
  void send_json(std::uint8_t type,const Json& value) {
    const std::string text=value.dump();send(Frame{type,0,{text.begin(),text.end()}});
  }
  void discard_channel(std::uint32_t channel) {
    std::lock_guard<std::mutex> lock(mutex_);
    for(auto it=queue_.begin();it!=queue_.end();){
      if(it->channel==channel){buffered_-=it->data.size()+9;it=queue_.erase(it);}else ++it;
    }
  }
  void finish() {
    {std::lock_guard<std::mutex> lock(mutex_);closing_=true;changed_.notify_one();}
    if(WaitForSingleObject(thread_.native_handle(),IoTimeoutMs)!=WAIT_OBJECT_0){abort();fail("CONTROL_OUTPUT_DRAIN");}
    thread_.join();if(failed())fail("CONTROL_CLOSED");
  }
 private:
  void abort()noexcept {
    if(!thread_.joinable())return;
    {std::lock_guard<std::mutex> lock(mutex_);aborted_=true;queue_.clear();changed_.notify_one();}
    // Cancellation is repeated until the dedicated writer observes shutdown, covering
    // the interval between its final queue check and a synchronous pipe write.
    while(WaitForSingleObject(thread_.native_handle(),20)==WAIT_TIMEOUT)CancelSynchronousIo(thread_.native_handle());
    thread_.join();
  }
  void run()noexcept {
    try{
      for(;;){Frame frame;
        {std::unique_lock<std::mutex> lock(mutex_);changed_.wait(lock,[this]{return aborted_||closing_||!queue_.empty();});
          if(aborted_||(closing_&&queue_.empty()))return;
          frame=std::move(queue_.front());queue_.pop_front();}
        control_.send(frame.type,frame.channel,frame.data);
        {std::lock_guard<std::mutex> lock(mutex_);buffered_-=frame.data.size()+9;}
      }
    }catch(...){std::lock_guard<std::mutex> lock(mutex_);failed_=true;changed_.notify_all();}
  }
  Control& control_;std::mutex mutex_;std::condition_variable changed_;std::deque<Frame> queue_;
  std::size_t buffered_=0;bool closing_=false,aborted_=false,failed_=false;std::thread thread_;
};

std::optional<Frame> available_control_frame(Control& control,ULONGLONG& partialSince) {
  const auto raw=_get_osfhandle(control.descriptor());if(raw==-1)fail("CONTROL_DESCRIPTOR");
  std::array<std::uint8_t,9> header{};DWORD copied=0,available=0;
  if(!PeekNamedPipe(reinterpret_cast<HANDLE>(raw),header.data(),static_cast<DWORD>(header.size()),&copied,&available,nullptr))fail("CONTROL_CLOSED");
  if(!available){partialSince=0;return std::nullopt;}
  if(!partialSince)partialSince=GetTickCount64();
  if(copied==header.size()){
    const auto length=(std::uint32_t(header[5])<<24)|(std::uint32_t(header[6])<<16)|(std::uint32_t(header[7])<<8)|header[8];
    if(!header[0]||header[0]>9||length>MaxFrame)fail("CONTROL_FRAME");
    if(available>=header.size()+length){partialSince=0;return control.receive();}
  }
  if(GetTickCount64()-partialSince>IoTimeoutMs)fail("CONTROL_FRAME_TIMEOUT");
  return std::nullopt;
}

Handle parent_process() {
  Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));if(!snapshot.valid())fail("WINDOWS_PARENT");
  PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);DWORD parent=0;
  if(!Process32FirstW(snapshot.get(),&entry))fail("WINDOWS_PARENT");
  do{if(entry.th32ProcessID==GetCurrentProcessId()){parent=entry.th32ParentProcessID;break;}}while(Process32NextW(snapshot.get(),&entry));
  if(!parent||parent==GetCurrentProcessId())fail("WINDOWS_PARENT");
  Handle process(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,parent));
  FILETIME created{},exited{},kernel{},user{},parentCreated{};
  if(!process.valid()||!GetProcessTimes(GetCurrentProcess(),&created,&exited,&kernel,&user)||
    !GetProcessTimes(process.get(),&parentCreated,&exited,&kernel,&user)||CompareFileTime(&parentCreated,&created)>0||
    WaitForSingleObject(process.get(),0)!=WAIT_TIMEOUT)fail("WINDOWS_PARENT");
  return process;
}

std::array<HANDLE,3> standard_handles() {
  std::array<HANDLE,3> handles{GetStdHandle(STD_INPUT_HANDLE),GetStdHandle(STD_OUTPUT_HANDLE),GetStdHandle(STD_ERROR_HANDLE)};
  for(auto value:handles)if(!value||value==INVALID_HANDLE_VALUE||GetFileType(value)==FILE_TYPE_UNKNOWN)fail("WINDOWS_STANDARD_HANDLE");
  return handles;
}

int managed_child(const fs::path& executable,const std::vector<std::string>& argv,const fs::path& cwd,const std::map<std::string,std::string>& env) {
  auto parent=parent_process();auto job=make_job();const auto source=standard_handles();
  std::array<Handle,3> owned;std::array<HANDLE,3> handles{};
  for(std::size_t i=0;i<handles.size();++i){HANDLE target=nullptr;
    if(!DuplicateHandle(GetCurrentProcess(),source[i],GetCurrentProcess(),&target,0,TRUE,DUPLICATE_SAME_ACCESS))fail("WINDOWS_STANDARD_HANDLE");
    owned[i].reset(target);handles[i]=target;}
  auto child=create_child(executable,argv,cwd,env,&handles,nullptr,job.get());
  try{
    BOOL inJob=FALSE;
    if(!IsProcessInJob(child.process.get(),job.get(),&inJob)||!inJob||WaitForSingleObject(parent.get(),0)!=WAIT_TIMEOUT||ResumeThread(child.thread.get())!=1)fail("WINDOWS_CHILD_ADMISSION");
    child.thread.reset();for(auto& handle:owned)handle.reset();
    HANDLE waits[2]={child.process.get(),parent.get()};
    const auto result=WaitForMultipleObjects(2,waits,FALSE,INFINITE);
    if(result!=WAIT_OBJECT_0){TerminateJobObject(job.get(),1);WaitForSingleObject(child.process.get(),IoTimeoutMs);fail("WINDOWS_PARENT_ENDED");}
    DWORD code=1;if(!GetExitCodeProcess(child.process.get(),&code))fail("WINDOWS_CHILD_EXIT");return static_cast<int>(code);
  }catch(...){TerminateJobObject(job.get(),1);TerminateProcess(child.process.get(),1);WaitForSingleObject(child.process.get(),IoTimeoutMs);throw;}
}

struct RemoteStdio {
  HANDLE process;std::array<HANDLE,3> values{};bool handedOff=false;
  explicit RemoteStdio(HANDLE target):process(target){
    const auto source=standard_handles();
    try{for(std::size_t i=0;i<values.size();++i)if(!DuplicateHandle(GetCurrentProcess(),source[i],process,&values[i],0,TRUE,DUPLICATE_SAME_ACCESS))fail("BROKER_STANDARD_HANDLE");}
    catch(...){close();throw;}
  }
  ~RemoteStdio(){if(!handedOff)close();}
  Json json()const{Json array=Json::array();for(auto value:values)array.push_back(static_cast<std::uint64_t>(reinterpret_cast<uintptr_t>(value)));return array;}
 private:
  void close()noexcept{for(auto value:values)if(value){HANDLE local=nullptr;
    if(DuplicateHandle(process,value,GetCurrentProcess(),&local,0,FALSE,DUPLICATE_SAME_ACCESS|DUPLICATE_CLOSE_SOURCE)&&local)CloseHandle(local);}}
};

struct ProxyChannel {
  Socket socket;
  std::deque<std::vector<std::uint8_t>> writes;
  std::size_t offset=0,buffered=0;
  bool readEnded=false,writeEnding=false,writeEnded=false;
  explicit ProxyChannel(Socket accepted):socket(std::move(accepted)){}
};

} // namespace

int run_windows_confinement(const Json& boot,Control& control) {
  validate_boot(boot);Winsock winsock;auto parent=parent_process();
  std::uint16_t port=0;auto listener=loopback_proxy(port);
  Pipe broker(connect_pipe(BrokerPipe),true);verify_broker(broker.handle());const auto registered=registered_policy();
  broker.send(Json{{"op","launch"},{"boot",boot},{"proxyPort",port}});
  const auto attachment=broker.receive();require_keys(attachment,{"op","workerPid"});
  if(string_field(attachment,"op")!="attach")fail("BROKER_ATTACH");
  const auto workerPid=static_cast<DWORD>(bounded_unsigned(attachment,"workerPid",1,MAXDWORD));
  Handle worker(OpenProcess(PROCESS_DUP_HANDLE|PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,workerPid));
  if(!worker.valid()||WaitForSingleObject(worker.get(),0)!=WAIT_TIMEOUT||!same_path(process_image(worker.get()),registered.executable))fail("BROKER_WORKER_IDENTITY");
  require_machine_path(registered.executable,false);
  auto workerImage=locked_file(registered.executable);if(hash_handle(workerImage.get())!=registered.guardSha256)fail("BROKER_WORKER_IDENTITY");
  HANDLE rawToken=nullptr;if(!OpenProcessToken(worker.get(),TOKEN_QUERY,&rawToken))fail("BROKER_WORKER_IDENTITY");Handle workerToken(rawToken);auto ownToken=current_token();
  if(token_sid(workerToken.get())!=token_sid(ownToken.get()))fail("BROKER_WORKER_IDENTITY");
  RemoteStdio stdio(worker.get());broker.send(Json{{"op","attached"},{"stdio",stdio.json()}});stdio.handedOff=true;
  const auto running=broker.receive();require_keys(running,{"op","pid","workerPid","securityEpoch"});
  if(string_field(running,"op")!="running"||bounded_unsigned(running,"workerPid",1,MAXDWORD)!=workerPid||epoch_value(running)!=registered.epoch)fail("BROKER_START");
  const auto cliPid=static_cast<DWORD>(bounded_unsigned(running,"pid",1,MAXDWORD));
  ControlOutput output(control);
  output.send_json(2,Json{{"schema","ki.unrealclaude.confinement-ready.v1"},{"pid",cliPid},{"proxyPort",port},{"platform","win32"},{"isolated",true},{"boundary","windows-native-client-wfp"}});
  std::map<std::uint32_t,std::unique_ptr<ProxyChannel>> channels;std::uint32_t nextChannel=1;
  std::optional<Frame> pending;std::size_t pendingBytes=0;ULONGLONG partialSince=0,backpressureSince=0,lastStatus=0;
  bool brokerEnded=false,stopping=false;DWORD exitCode=1;Json signal=nullptr;
  auto drop_channel=[&](std::uint32_t id,bool notify){
    auto it=channels.find(id);if(it==channels.end())return;
    pendingBytes-=it->second->buffered;channels.erase(it);if(!notify)output.discard_channel(id);
    if(notify)output.send(Frame{6,id,{}});
  };
  auto broker_reply=[&](const Json& response)->std::string{
    const auto op=string_field(response,"op",32);
    if(op=="exited"){require_keys(response,{"op","code"});exitCode=static_cast<DWORD>(bounded_unsigned(response,"code",0,MAXDWORD));brokerEnded=true;}
    else if(op=="error")fail("BROKER_SESSION_REJECTED");
    return op;
  };
  try{
    while(!stopping&&!brokerEnded){
      if(output.failed())fail("CONTROL_CLOSED");
      if(WaitForSingleObject(parent.get(),0)!=WAIT_TIMEOUT)fail("WINDOWS_PARENT_ENDED");
      // The service owns the kill-on-close job. This heartbeat also observes exit,
      // epoch revocation, owner Stop, and the service's bounded session lifetime.
      const auto now=GetTickCount64();
      if(now-lastStatus>=250){broker.send(Json{{"op","status"}});const auto response=broker.receive();const auto op=broker_reply(response);
        if(brokerEnded)break;if(op!="running")fail("BROKER_STATUS");require_keys(response,{"op"});lastStatus=now;}
      for(unsigned received=0;received<16&&!stopping;++received){
        if(!pending)pending=available_control_frame(control,partialSince);
        if(!pending)break;
        const auto& frame=*pending;
        if(frame.type==7){if(frame.channel||!frame.data.empty())fail("CONTROL_STOP");stopping=true;signal="SIGTERM";pending.reset();break;}
        if(frame.type==9){if(frame.channel)fail("CONTROL_ERROR");fail("TRANSPORT_REJECTED");}
        if((frame.type!=4&&frame.type!=5&&frame.type!=6)||!frame.channel||frame.channel>=nextChannel||
          (frame.type!=4&&!frame.data.empty()))fail("CONTROL_DIRECTION");
        auto it=channels.find(frame.channel);
        if(it==channels.end()){pending.reset();backpressureSince=0;continue;}
        auto& channel=*it->second;
        if(frame.type==4){
          if(frame.data.empty()||channel.writeEnding)fail("CONTROL_CHANNEL_STATE");
          if(channel.buffered+frame.data.size()>4*MaxFrame||pendingBytes+frame.data.size()>MaxChannels*MaxFrame){
            if(!backpressureSince)backpressureSince=GetTickCount64();
            if(GetTickCount64()-backpressureSince>IoTimeoutMs)fail("CONTROL_BACKPRESSURE");break;
          }
          channel.buffered+=frame.data.size();pendingBytes+=frame.data.size();channel.writes.push_back(std::move(pending->data));
        }else if(frame.type==5){if(channel.writeEnding)fail("CONTROL_CHANNEL_STATE");channel.writeEnding=true;}
        else drop_channel(frame.channel,false);
        pending.reset();backpressureSince=0;
      }
      if(stopping)break;
      fd_set readable,writable;FD_ZERO(&readable);FD_ZERO(&writable);
      if(channels.size()<MaxChannels&&output.has_capacity(0))FD_SET(listener.value,&readable);
      for(auto& item:channels){auto& channel=*item.second;
        if(channel.writeEnding&&!channel.writeEnded&&channel.writes.empty()){
          if(shutdown(channel.socket.value,SD_SEND)!=0&&WSAGetLastError()!=WSAENOTCONN)fail("WINDOWS_PROXY_SHUTDOWN");channel.writeEnded=true;}
        if(!channel.readEnded&&output.has_capacity())FD_SET(channel.socket.value,&readable);
        if(!channel.writes.empty())FD_SET(channel.socket.value,&writable);
      }
      timeval timeout{0,25000};int ready=0;
      if(readable.fd_count||writable.fd_count)ready=select(0,&readable,&writable,nullptr,&timeout);
      else if(WaitForSingleObject(parent.get(),25)!=WAIT_TIMEOUT)fail("WINDOWS_PARENT_ENDED");
      if(ready==SOCKET_ERROR)fail("WINDOWS_PROXY_SELECT");
      if(FD_ISSET(listener.value,&readable)){
        sockaddr_in peer{};int length=sizeof(peer);Socket accepted(accept(listener.value,reinterpret_cast<sockaddr*>(&peer),&length));
        if(accepted.value!=INVALID_SOCKET){
          if(length!=sizeof(peer)||peer.sin_family!=AF_INET||peer.sin_addr.s_addr!=htonl(INADDR_LOOPBACK))fail("WINDOWS_PROXY_PEER");
          nonblocking_socket(accepted.value);
          broker.send(Json{{"op","peer"},{"clientPort",ntohs(peer.sin_port)}});const auto response=broker.receive();const auto op=broker_reply(response);
          if(brokerEnded)break;
          if(op!="peer")fail("BROKER_PEER_REPLY");require_keys(response,{"op","allowed"});if(!response.at("allowed").is_boolean())fail("BROKER_PEER_REPLY");
          if(response.at("allowed").get<bool>()){
            if(nextChannel>65536)fail("WINDOWS_CHANNEL_LIMIT");const auto id=nextChannel++;
            channels.emplace(id,std::make_unique<ProxyChannel>(std::move(accepted)));output.send(Frame{3,id,{}});
          }
        }else if(WSAGetLastError()!=WSAEWOULDBLOCK)fail("WINDOWS_PROXY_ACCEPT");
      }
      for(auto it=channels.begin();it!=channels.end();){
        const auto id=it->first;auto& channel=*it->second;bool failed=false;
        if(FD_ISSET(channel.socket.value,&writable)&&!channel.writes.empty()){
          auto& data=channel.writes.front();const int written=send(channel.socket.value,reinterpret_cast<const char*>(data.data()+channel.offset),static_cast<int>(data.size()-channel.offset),0);
          if(written>0){channel.offset+=static_cast<std::size_t>(written);channel.buffered-=static_cast<std::size_t>(written);pendingBytes-=static_cast<std::size_t>(written);
            if(channel.offset==data.size()){channel.writes.pop_front();channel.offset=0;}}
          else if(written==0||WSAGetLastError()!=WSAEWOULDBLOCK)failed=true;
        }
        if(!failed&&!channel.readEnded&&FD_ISSET(channel.socket.value,&readable)&&output.has_capacity()){
          std::vector<std::uint8_t> data(MaxFrame);const int count=recv(channel.socket.value,reinterpret_cast<char*>(data.data()),static_cast<int>(data.size()),0);
          if(count>0){data.resize(static_cast<std::size_t>(count));output.send(Frame{4,id,std::move(data)});}
          else if(count==0){channel.readEnded=true;output.send(Frame{5,id,{}});}
          else if(WSAGetLastError()!=WSAEWOULDBLOCK)failed=true;
        }
        ++it;
        if(failed)drop_channel(id,true);
        else if(channel.readEnded&&channel.writeEnded&&channel.writes.empty()&&output.has_capacity(0)){
          pendingBytes-=channel.buffered;channels.erase(id);output.send(Frame{6,id,{}});
        }
      }
    }
    listener.reset();
    if(!brokerEnded){broker.send(Json{{"op","stop"}});const auto stopped=broker.receive();require_keys(stopped,{"op"});if(string_field(stopped,"op")!="stopped")fail("BROKER_STOP");exitCode=1;}
    for(const auto& item:channels)output.send(Frame{6,item.first,{}});channels.clear();
    output.send_json(8,Json{{"code",exitCode},{"signal",signal}});output.finish();return static_cast<int>(exitCode);
  }catch(...){
    listener.reset();channels.clear();
    if(!brokerEnded){try{broker.send(Json{{"op","stop"}},1000);broker.receive(1000);}catch(...) {}}
    throw;
  }
}

int windows_service_command(int argc,char** argv) {
  if(argc<2)return -1;
  const std::string mode=argv[1];
  if(mode=="--windows-confined-worker"){
    if(argc!=3)fail("BROKER_WORKER_ARGUMENTS");std::exit(confined_worker(wide(argv[2])));
  }
  if(mode=="--install-windows-broker"){
    if(argc!=5)fail("BROKER_INSTALL_ARGUMENTS");return install_service(absolute_path(argv[2]),argv[3],argv[4]);
  }
  if(mode=="--windows-broker-service"){
    if(argc!=6)fail("BROKER_SERVICE_ARGUMENTS");auto token=current_token();if(token_sid(token.get())!="S-1-5-18")fail("BROKER_SERVICE_IDENTITY");
    ServicePolicy.config=absolute_path(argv[2]);ServicePolicy.configSha256=argv[3];ServicePolicy.guardSha256=argv[4];
    require_digest(ServicePolicy.configSha256);require_digest(ServicePolicy.guardSha256);ServicePolicy.epoch=epoch_value(Json{{"securityEpoch",argv[5]}});ServicePolicy.executable=self_image();
    SERVICE_TABLE_ENTRYW table[]={{const_cast<wchar_t*>(ServiceName),service_main},{nullptr,nullptr}};
    if(!StartServiceCtrlDispatcherW(table))fail("BROKER_SERVICE_DISPATCH");return 0;
  }
  return -1;
}

int launch_windows_bootstrap(const Json& config,const fs::path& configFile) {
  const auto runtime=absolute_path(string_field(config,"nodeExecutable")),entry=absolute_path(string_field(config,"bootstrapFile"));
  require_protected_path(runtime,false);require_protected_path(entry,false);require_protected_path(configFile,false);
  auto runtimeLease=locked_file(runtime),entryLease=locked_file(entry),configLease=locked_file(configFile);
  if(read_json(configFile,16384)!=config)fail("BOOTSTRAP_CONFIGURATION_CHANGED");
  if(hash_handle(runtimeLease.get())!=string_field(config,"nodeSha256")||hash_handle(entryLease.get())!=string_field(config,"bootstrapSha256"))fail("BOOTSTRAP_ARTIFACT_PIN");
  const auto lockDigest=string_field(config,"bootstrapLockSha256");require_digest(lockDigest);
  auto env=clean_environment(inherited_environment());
  return managed_child(runtime,{entry.u8string(),"--lock-sha256",lockDigest,"--configuration",configFile.u8string()},fs::current_path(),env);
}

int launch_windows_bridge_relay(const fs::path& runtime,const std::string& runtimeSha256,const fs::path& entry,const std::string& entrySha256,const std::string& proxyURL) {
  require_digest(runtimeSha256);require_digest(entrySha256);require_protected_path(runtime,false);require_protected_path(entry,false);
  auto runtimeLease=locked_file(runtime),entryLease=locked_file(entry);
  if(hash_handle(runtimeLease.get())!=runtimeSha256||hash_handle(entryLease.get())!=entrySha256)fail("BRIDGE_ARTIFACT_PIN");
  const auto source=read_pinned_entry(entry,entrySha256);
  auto env=clean_environment(inherited_environment());env["UNREALCLAUDE_SESSION_PROXY"]=proxyURL;
  return managed_child(runtime,{"--input-type=module","--eval",source},fs::current_path(),env);
}

} // namespace kiuc
#endif
