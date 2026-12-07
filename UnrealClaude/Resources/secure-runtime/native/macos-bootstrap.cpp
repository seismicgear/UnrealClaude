// Copyright Natali Caggiano. All Rights Reserved.
#include "macos-custody.h"
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecCode.h>
#include <Security/SecStaticCode.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <poll.h>
#include <spawn.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace kiuc {
namespace {
template<class T> struct CFObject {
  T value = nullptr;
  ~CFObject() { if (value) CFRelease(value); }
  CFObject() = default;
  CFObject(const CFObject&) = delete;
  CFObject& operator=(const CFObject&) = delete;
};
struct Descriptor {
  int value = -1;
  explicit Descriptor(int descriptor = -1) : value(descriptor) {}
  ~Descriptor() { if (value >= 0) close(value); }
  Descriptor(const Descriptor&) = delete;
  Descriptor& operator=(const Descriptor&) = delete;
};
volatile sig_atomic_t interrupted = 0;
void stop_signal(int) { interrupted = 1; }
void install_signals() {
  struct sigaction action{};
  action.sa_handler = stop_signal;
  sigemptyset(&action.sa_mask);
  if (sigaction(SIGTERM, &action, nullptr) || sigaction(SIGINT, &action, nullptr) ||
      sigaction(SIGHUP, &action, nullptr)) fail("MAC_SIGNAL_CUSTODY");
}
std::uint32_t number(CFDictionaryRef dictionary, CFStringRef key) {
  const auto value = CFDictionaryGetValue(dictionary, key);
  std::int64_t integer = -1;
  if (!value || CFGetTypeID(value) != CFNumberGetTypeID() ||
      !CFNumberGetValue(static_cast<CFNumberRef>(value), kCFNumberSInt64Type, &integer) ||
      integer < 0 || integer > UINT32_MAX) fail("MAC_SIGNATURE_INFORMATION");
  return static_cast<std::uint32_t>(integer);
}
std::vector<std::uint8_t> identity(CFDictionaryRef dictionary) {
  const auto raw = CFDictionaryGetValue(dictionary, kSecCodeInfoUnique);
  if (!raw || CFGetTypeID(raw) != CFDataGetTypeID()) fail("MAC_SIGNATURE_IDENTITY");
  const auto data = static_cast<CFDataRef>(raw);
  const auto length = CFDataGetLength(data);
  if (length <= 0 || length > 64) fail("MAC_SIGNATURE_IDENTITY");
  return {CFDataGetBytePtr(data), CFDataGetBytePtr(data) + length};
}
void require_hardened(CFDictionaryRef information, bool guard) {
  if (!(number(information, kSecCodeInfoFlags) & kSecCodeSignatureRuntime))
    fail("MAC_HARDENED_RUNTIME_REQUIRED");
  const auto raw = CFDictionaryGetValue(information, kSecCodeInfoEntitlementsDict);
  if (!raw) return;
  if (CFGetTypeID(raw) != CFDictionaryGetTypeID()) fail("MAC_ENTITLEMENTS");
  const auto entitlements = static_cast<CFDictionaryRef>(raw);
  // The guard has no JIT. Node may carry allow-jit, but neither image may opt
  // out of dyld/library validation or permit task-port/debugger injection.
  if (guard && CFDictionaryGetCount(entitlements)) fail("MAC_GUARD_ENTITLEMENTS");
  for (const auto key : {CFSTR("com.apple.security.cs.allow-dyld-environment-variables"),
                        CFSTR("com.apple.security.cs.disable-library-validation"),
                        CFSTR("com.apple.security.get-task-allow"), CFSTR("get-task-allow"),
                        CFSTR("com.apple.security.cs.debugger")})
    if (CFDictionaryContainsKey(entitlements, key)) fail("MAC_INJECTION_ENTITLEMENT");
}
bool same_file(const struct stat& left, const struct stat& right) {
  return left.st_dev == right.st_dev && left.st_ino == right.st_ino &&
    left.st_size == right.st_size && left.st_mode == right.st_mode &&
    left.st_uid == right.st_uid && left.st_gid == right.st_gid &&
    left.st_mtimespec.tv_sec == right.st_mtimespec.tv_sec &&
    left.st_mtimespec.tv_nsec == right.st_mtimespec.tv_nsec &&
    left.st_ctimespec.tv_sec == right.st_ctimespec.tv_sec &&
    left.st_ctimespec.tv_nsec == right.st_ctimespec.tv_nsec;
}
void require_held_path(int descriptor, const fs::path& path, const struct stat& original) {
  struct stat held{}, current{};
  if (fstat(descriptor, &held) || lstat(path.c_str(), &current) ||
      !S_ISREG(current.st_mode) || current.st_nlink != 1 ||
      !same_file(original, held) || !same_file(held, current)) fail("MAC_IMAGE_CHANGED");
}
void require_native_image(int descriptor) {
  mach_header_64 header{};
  if (pread(descriptor, &header, sizeof(header), 0) != sizeof(header) ||
      header.magic != MH_MAGIC_64 || header.filetype != MH_EXECUTE)
    fail("MAC_NATIVE_IMAGE_REQUIRED");
#if defined(__arm64__) || defined(__aarch64__)
  if (header.cputype != CPU_TYPE_ARM64) fail("MAC_IMAGE_ARCHITECTURE");
#elif defined(__x86_64__)
  if (header.cputype != CPU_TYPE_X86_64) fail("MAC_IMAGE_ARCHITECTURE");
#else
  fail("MAC_IMAGE_ARCHITECTURE");
#endif
}
std::vector<std::uint8_t> disk_identity(const fs::path& path, bool hardened) {
  const auto text = path.u8string();
  CFObject<CFURLRef> url;
  url.value = CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault,
    reinterpret_cast<const UInt8*>(text.data()), text.size(), false);
  CFObject<SecStaticCodeRef> code;
  if (!url.value || SecStaticCodeCreateWithPath(url.value, kSecCSDefaultFlags, &code.value) ||
      SecStaticCodeCheckValidity(code.value, kSecCSStrictValidate | kSecCSCheckAllArchitectures,
                                 nullptr)) fail("MAC_IMAGE_SIGNATURE");
  CFObject<CFDictionaryRef> information;
  if (SecCodeCopySigningInformation(code.value, kSecCSSigningInformation, &information.value) ||
      !information.value) fail("MAC_IMAGE_SIGNATURE");
  if (hardened) require_hardened(information.value, false);
  return identity(information.value);
}
void require_loaded_identity(pid_t pid, const std::vector<std::uint8_t>& expected,
                             bool hardened) {
  CFObject<CFNumberRef> pidNumber;
  pidNumber.value = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &pid);
  const void* keys[] = {kSecGuestAttributePid};
  const void* values[] = {pidNumber.value};
  CFObject<CFDictionaryRef> attributes;
  attributes.value = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 1,
    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  CFObject<SecCodeRef> code;
  if (!pidNumber.value || !attributes.value ||
      SecCodeCopyGuestWithAttributes(nullptr, attributes.value, kSecCSDefaultFlags, &code.value) ||
      SecCodeCheckValidity(code.value, kSecCSDefaultFlags, nullptr)) fail("MAC_LOADED_SIGNATURE");
  CFObject<CFDictionaryRef> information;
  if (SecCodeCopySigningInformation(reinterpret_cast<SecStaticCodeRef>(code.value),
        kSecCSSigningInformation | kSecCSDynamicInformation, &information.value) ||
      !information.value || identity(information.value) != expected)
    fail("MAC_LOADED_IMAGE_MISMATCH");
  const auto state = number(information.value, kSecCodeInfoStatus);
  if (!(state & kSecCodeStatusValid) || (state & kSecCodeStatusDebugged))
    fail("MAC_LOADED_IMAGE_INVALID");
  if (hardened) require_hardened(information.value, false);
}
void require_local_stdio(int descriptor) {
  struct stat metadata{};
  if (fstat(descriptor, &metadata)) fail("MAC_STANDARD_IO");
  if (S_ISFIFO(metadata.st_mode)) return;
  if (S_ISSOCK(metadata.st_mode)) {
    sockaddr_storage address{};
    socklen_t length = sizeof(address);
    if (!getsockname(descriptor, reinterpret_cast<sockaddr*>(&address), &length) &&
        address.ss_family == AF_UNIX) return;
  }
  fail("MAC_STANDARD_IO");
}
int guarded_node(const fs::path& runtime, const std::string& runtimeSha256,
                 const std::vector<std::string>& arguments,
                 std::map<std::string,std::string> environment, const fs::path& cwd) {
  for (int descriptor = 0; descriptor != 3; ++descriptor) require_local_stdio(descriptor);
  const auto parent = macos::birth(getppid());
  int ends[2];
  if (pipe(ends)) fail("MAC_NODE_CUSTODY");
  Descriptor reader(ends[0]), writer(ends[1]);
  macos::descriptor_flags(reader.value);
  macos::descriptor_flags(writer.value);
  environment["KI_UNREALCLAUDE_CUSTODY_FD"] = "4";
  environment["KI_UNREALCLAUDE_CUSTODY_PARENT"] = std::to_string(getpid());
  macos::Child child;
  install_signals();
  macos::spawn_admitted(child, runtime, runtimeSha256, arguments, environment, cwd,
    {{0,0},{1,1},{2,2},{reader.value,4}}, true);
  close(reader.value); reader.value = -1;
  if (!macos::alive(parent) || getppid() != parent.pid || interrupted)
    fail("MAC_NODE_PARENT_EXITED");
  macos::resume(child);
  // The guard owns only custody after launch. It never reads private stdin and
  // does not hold the editor's output pipes open after the Node child closes.
  close(0); close(1); close(2);
  int status = 0;
  while (!interrupted && macos::alive(parent) && getppid() == parent.pid) {
    const auto result = macos::collect(child, status, false);
    if (result == 1) return macos::exit_code(status);
    poll(nullptr, 0, 100);
  }
  // EOF on fd4 is also observed by Node when this guard is killed abruptly.
  close(writer.value); writer.value = -1;
  macos::signal_process(child.process, SIGKILL);
  macos::collect(child, status, true);
  return 1;
}
}

namespace macos {
std::string self_digest() {
  const auto image = macos_this_executable();
  require_protected_path(image, false);
  Descriptor held(open(image.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
  struct stat original{};
  if (held.value < 0 || fstat(held.value, &original)) fail("MAC_GUARD_PIN");
  const auto digest = sha256_descriptor(held.value);
  const auto signature = disk_identity(image, true);
  require_loaded_identity(getpid(), signature, true);
  require_held_path(held.value, image, original);
  return digest;
}
Birth birth(pid_t pid) {
  proc_bsdinfo information{};
  if (pid <= 1 || proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &information, sizeof(information)) !=
      sizeof(information) || information.pbi_pid != static_cast<std::uint32_t>(pid) ||
      information.pbi_uid != geteuid()) fail("MAC_PROCESS_CUSTODY");
  return {pid, information.pbi_start_tvsec, information.pbi_start_tvusec, information.pbi_uid};
}
bool alive(const Birth& process) {
  proc_bsdinfo information{};
  return process.pid > 1 && proc_pidinfo(process.pid, PROC_PIDTBSDINFO, 0, &information,
      sizeof(information)) == sizeof(information) &&
    information.pbi_pid == static_cast<std::uint32_t>(process.pid) &&
    information.pbi_uid == process.uid && information.pbi_start_tvsec == process.seconds &&
    information.pbi_start_tvusec == process.microseconds;
}
void signal_process(const Birth& process, int value) {
  if (alive(process)) kill(process.pid, value);
}
void require_pipe(int descriptor) {
  struct stat information{};
  if (fstat(descriptor, &information) || !S_ISFIFO(information.st_mode))
    fail("MAC_CUSTODY_PIPE");
}
void require_control_parent(int descriptor, const Birth& parent) {
  uid_t uid = static_cast<uid_t>(-1); gid_t gid = static_cast<gid_t>(-1);
  pid_t peer = -1; socklen_t size = sizeof(peer);
  if (getpeereid(descriptor, &uid, &gid) || uid != geteuid() ||
      getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERPID, &peer, &size) ||
      size != sizeof(peer) || peer != parent.pid || getppid() != parent.pid || !alive(parent))
    fail("MAC_CONTROL_PEER");
}
void descriptor_flags(int descriptor, bool nonblocking) {
  const int flags = fcntl(descriptor, F_GETFD);
  if (flags < 0 || fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC)) fail("MAC_DESCRIPTOR_FLAGS");
  if (nonblocking) {
    const int status = fcntl(descriptor, F_GETFL);
    if (status < 0 || fcntl(descriptor, F_SETFL, status | O_NONBLOCK)) fail("MAC_DESCRIPTOR_FLAGS");
  }
}
Child::~Child() {
  // An unreaped child retains its PID. This also removes a child that failed
  // admission while suspended, before a complete Birth could be obtained.
  if (process.pid > 1 && !collected) {
    kill(process.pid, SIGKILL);
    while (waitpid(process.pid, nullptr, 0) < 0 && errno == EINTR) {}
  }
}
void spawn_admitted(Child& child, const fs::path& image, const std::string& expected,
                    const std::vector<std::string>& arguments,
                    const std::map<std::string,std::string>& environment,
                    const fs::path& workingDirectory,
                    const std::vector<std::pair<int,int>>& descriptors,
                    bool hardened) {
  require_digest(expected);
  require_protected_path(image, false);
  Descriptor opened(open(image.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
  struct stat original{};
  if (opened.value < 0 || fstat(opened.value, &original) || !S_ISREG(original.st_mode) ||
      sha256_descriptor(opened.value) != expected) fail("MAC_IMAGE_PIN");
  require_native_image(opened.value);
  const auto signature = disk_identity(image, hardened);
  require_held_path(opened.value, image, original);
  std::vector<std::string> argumentStorage = {image.u8string()};
  argumentStorage.insert(argumentStorage.end(), arguments.begin(), arguments.end());
  std::vector<char*> argv;
  for (auto& argument : argumentStorage) argv.push_back(argument.data());
  argv.push_back(nullptr);
  std::vector<std::string> environmentStorage;
  for (const auto& item : environment) environmentStorage.push_back(item.first + "=" + item.second);
  std::vector<char*> envp;
  for (auto& item : environmentStorage) envp.push_back(item.data());
  envp.push_back(nullptr);
  posix_spawnattr_t attributes;
  posix_spawn_file_actions_t actions;
  // Preserve waitpid custody even when an ancestor ignored SIGCHLD. A child
  // must retain its PID until this guardian explicitly collects its status.
  struct sigaction reap{};
  reap.sa_handler = SIG_DFL; sigemptyset(&reap.sa_mask);
  if (sigaction(SIGCHLD, &reap, nullptr)) fail("MAC_CHILD_REAP_POLICY");
  if (posix_spawnattr_init(&attributes)) fail("MAC_SPAWN_ATTRIBUTES");
  if (posix_spawn_file_actions_init(&actions)) {
    posix_spawnattr_destroy(&attributes); fail("MAC_SPAWN_ACTIONS");
  }
  try {
    sigset_t empty, defaults;
    sigemptyset(&empty); sigemptyset(&defaults);
    for (int value : {SIGTERM,SIGINT,SIGHUP,SIGPIPE,SIGCHLD}) sigaddset(&defaults, value);
    if (posix_spawnattr_setflags(&attributes, POSIX_SPAWN_START_SUSPENDED |
        POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF |
        POSIX_SPAWN_SETSID) || posix_spawnattr_setsigmask(&attributes, &empty) ||
        posix_spawnattr_setsigdefault(&attributes, &defaults) ||
        posix_spawn_file_actions_addchdir_np(&actions, workingDirectory.c_str()))
      fail("MAC_SPAWN_POLICY");
    for (const auto& mapping : descriptors)
      if (posix_spawn_file_actions_adddup2(&actions, mapping.first, mapping.second))
        fail("MAC_SPAWN_DESCRIPTOR");
    // Do not retain a second copy of any explicitly mapped control/lifetime FD.
    for (const auto& mapping : descriptors) {
      if (mapping.first != mapping.second && std::none_of(descriptors.begin(), descriptors.end(),
          [&](const auto& other) { return other.second == mapping.first; }) &&
          posix_spawn_file_actions_addclose(&actions, mapping.first)) fail("MAC_SPAWN_DESCRIPTOR");
    }
    pid_t pid = -1;
    if (posix_spawn(&pid, image.c_str(), &actions, &attributes, argv.data(), envp.data()))
      fail("MAC_IMAGE_EXEC");
    child.process.pid = pid;
    child.process = birth(pid);
    require_loaded_identity(pid, signature, hardened);
    // Re-read the held image while the loaded process is suspended. The loaded
    // signature and full-file pin must both still match the admission decision.
    if (sha256_descriptor(opened.value) != expected) fail("MAC_IMAGE_CHANGED");
    require_held_path(opened.value, image, original);
  } catch (...) {
    posix_spawn_file_actions_destroy(&actions); posix_spawnattr_destroy(&attributes); throw;
  }
  posix_spawn_file_actions_destroy(&actions); posix_spawnattr_destroy(&attributes);
}
void resume(const Child& child) {
  if (!alive(child.process) || kill(child.process.pid, SIGCONT)) fail("MAC_CHILD_RESUME");
}
int collect(Child& child, int& status, bool wait) {
  if (child.collected) return 1;
  pid_t result;
  do { result = waitpid(child.process.pid, &status, wait ? 0 : WNOHANG); }
  while (result < 0 && errno == EINTR);
  if (result < 0) fail("MAC_CHILD_WAIT");
  if (!result) return 0;
  child.collected = true; return 1;
}
int exit_code(int status) { return WIFEXITED(status) ? WEXITSTATUS(status) : 1; }
}

void require_macos_hardened_guard() {
  CFObject<SecCodeRef> code;
  CFObject<CFDictionaryRef> information;
  if (SecCodeCopySelf(kSecCSDefaultFlags, &code.value) ||
      SecCodeCheckValidity(code.value, kSecCSDefaultFlags, nullptr) ||
      SecCodeCopySigningInformation(reinterpret_cast<SecStaticCodeRef>(code.value),
        kSecCSSigningInformation | kSecCSDynamicInformation, &information.value) ||
      !information.value) fail("MAC_GUARD_SIGNATURE");
  const auto state = number(information.value, kSecCodeInfoStatus);
  if (!(state & kSecCodeStatusValid) || (state & kSecCodeStatusDebugged))
    fail("MAC_GUARD_STATUS");
  require_hardened(information.value, true);
}
fs::path macos_this_executable() {
  std::vector<char> bytes(32768);
  std::uint32_t size = static_cast<std::uint32_t>(bytes.size());
  if (_NSGetExecutablePath(bytes.data(), &size)) fail("MAC_GUARD_PATH");
  return fs::canonical(fs::path(bytes.data()));
}
int launch_macos_bootstrap(const Json& config, const fs::path& configFile) {
  const auto runtime = absolute_path(string_field(config, "nodeExecutable"));
  const auto entry = absolute_path(string_field(config, "bootstrapFile"));
  const auto expected = string_field(config, "bootstrapSha256");
  require_protected_path(entry, false);
  if (sha256_file(entry) != expected) fail("MAC_BOOTSTRAP_ENTRY_PIN");
  return guarded_node(runtime, string_field(config, "nodeSha256"),
    {entry.u8string(), "--lock-sha256", string_field(config, "bootstrapLockSha256"),
     "--configuration", configFile.u8string()},
    clean_environment(inherited_environment()), entry.parent_path());
}
int launch_macos_bridge_relay(const fs::path& runtime, const std::string& runtimeSha256,
                              const fs::path& entry, const std::string& entrySha256,
                              const std::string& proxyURL) {
  const auto source = read_pinned_entry(entry, entrySha256);
  auto environment = clean_environment(inherited_environment());
  environment["UNREALCLAUDE_SESSION_PROXY"] = proxyURL;
  return guarded_node(runtime, runtimeSha256, {"--input-type=module", "--eval", source},
    environment, fs::current_path());
}
}
