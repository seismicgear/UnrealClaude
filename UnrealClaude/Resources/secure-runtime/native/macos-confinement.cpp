// Copyright Natali Caggiano. All Rights Reserved.
#include "macos-custody.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <libproc.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sandbox.h>
#include <set>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace kiuc {
namespace {
constexpr std::size_t MaxProcesses = 512;
constexpr std::size_t MaxRetainedProcesses = 4096;
constexpr std::size_t MaxDescriptors = 4096;
constexpr std::size_t MaxSocketInspections = 32768;
volatile sig_atomic_t interrupted = 0;
void stop_signal(int) { interrupted = 1; }
void install_signals() {
  struct sigaction action{};
  action.sa_handler = stop_signal;
  sigemptyset(&action.sa_mask);
  if (sigaction(SIGTERM, &action, nullptr) || sigaction(SIGINT, &action, nullptr) ||
      sigaction(SIGHUP, &action, nullptr)) fail("MAC_SIGNAL_CUSTODY");
}
struct Descriptor {
  int value = -1;
  explicit Descriptor(int descriptor = -1) : value(descriptor) {}
  ~Descriptor() { if (value >= 0) close(value); }
  Descriptor(const Descriptor&) = delete;
  Descriptor& operator=(const Descriptor&) = delete;
};
bool read_birth(pid_t pid, macos::Birth& process, pid_t* parent = nullptr) {
  proc_bsdinfo information{};
  if (pid <= 1 || proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &information, sizeof(information)) !=
      sizeof(information) || information.pbi_pid != static_cast<std::uint32_t>(pid) ||
      information.pbi_uid != geteuid()) return false;
  process = {pid, information.pbi_start_tvsec, information.pbi_start_tvusec, information.pbi_uid};
  if (parent) *parent = static_cast<pid_t>(information.pbi_ppid);
  return true;
}
bool same_birth(const macos::Birth& left, const macos::Birth& right) {
  return left.pid == right.pid && left.seconds == right.seconds &&
    left.microseconds == right.microseconds && left.uid == right.uid;
}
bool later_or_equal(const macos::Birth& left, const macos::Birth& right) {
  return left.seconds > right.seconds ||
    (left.seconds == right.seconds && left.microseconds >= right.microseconds);
}
bool descendant(const macos::Birth& candidate, const macos::Birth& root) {
  if (!macos::alive(root) || !macos::alive(candidate)) return false;
  auto current = candidate;
  for (std::size_t depth = 0; depth < 64; ++depth) {
    if (same_birth(current, root)) return true;
    pid_t parent = -1;
    macos::Birth snapshot;
    if (!read_birth(current.pid, snapshot, &parent) || !same_birth(current, snapshot) ||
        !later_or_equal(current, root) || parent <= 1) return false;
    macos::Birth ancestor;
    if (!read_birth(parent, ancestor) || !later_or_equal(current, ancestor) ||
        !macos::alive(current)) return false;
    current = ancestor;
  }
  return false;
}
class ProcessTree {
 public:
  explicit ProcessTree(macos::Birth root) : root_(root) { remember(root); }
  ~ProcessTree() { stop(); }
  ProcessTree(const ProcessTree&) = delete;
  ProcessTree& operator=(const ProcessTree&) = delete;
  std::vector<macos::Birth> snapshot() {
    std::vector<macos::Birth> current;
    if (!macos::alive(root_)) return current;
    current.push_back(root_);
    std::set<pid_t> seen{root_.pid};
    for (std::size_t index = 0; index < current.size(); ++index) {
      const auto parent = current[index];
      if (!macos::alive(parent)) continue;
      std::array<pid_t, MaxProcesses + 1> children{};
      // Unlike proc_listpids, proc_listchildpids returns a PID count, not bytes.
      const int count = proc_listchildpids(parent.pid, children.data(), sizeof(children));
      if (count < 0 || count >= static_cast<int>(children.size())) fail("MAC_PROCESS_BOUND");
      for (int index = 0; index < count; ++index) {
        const pid_t pid = children[static_cast<std::size_t>(index)];
        if (pid <= 1 || seen.count(pid)) continue;
        macos::Birth child; pid_t actualParent = -1;
        if (!read_birth(pid, child, &actualParent) || actualParent != parent.pid ||
            !later_or_equal(child, parent) || !macos::alive(parent) || !descendant(child, root_)) continue;
        if (current.size() >= MaxProcesses) fail("MAC_PROCESS_BOUND");
        seen.insert(pid); current.push_back(child); remember(child);
      }
    }
    return current;
  }
  void stop() noexcept {
    // Reparented processes already observed remain identified by birth time.
    // Every surviving descendant retains Seatbelt, and closing the listener
    // removes its only permitted IP destination even if it detached between scans.
    try { snapshot(); } catch (...) {}
    for (auto item = retained_.rbegin(); item != retained_.rend(); ++item)
      macos::signal_process(*item, SIGKILL);
  }
  bool contains(const macos::Birth& candidate) const { return descendant(candidate, root_); }
 private:
  void remember(const macos::Birth& process) {
    if (std::any_of(retained_.begin(), retained_.end(), [&](const auto& item) {
          return same_birth(item, process); })) return;
    if (retained_.size() >= MaxRetainedProcesses) fail("MAC_PROCESS_LIFETIME_BOUND");
    retained_.push_back(process);
  }
  macos::Birth root_;
  std::vector<macos::Birth> retained_;
};
bool connection_owner(ProcessTree& tree, const sockaddr_storage& peer,
                       std::uint16_t proxyPort, macos::Birth& owner) {
  const bool ipv4 = peer.ss_family == AF_INET;
  const auto peerPort = ipv4 ? reinterpret_cast<const sockaddr_in*>(&peer)->sin_port :
    reinterpret_cast<const sockaddr_in6*>(&peer)->sin6_port;
  std::size_t inspected = 0;
  for (const auto& process : tree.snapshot()) {
    std::vector<proc_fdinfo> descriptors(MaxDescriptors + 1);
    const int bytes = proc_pidinfo(process.pid, PROC_PIDLISTFDS, 0, descriptors.data(),
                                  static_cast<int>(descriptors.size() * sizeof(proc_fdinfo)));
    if (bytes <= 0) continue;
    if (bytes % sizeof(proc_fdinfo) || bytes >= static_cast<int>(descriptors.size() * sizeof(proc_fdinfo)))
      fail("MAC_SOCKET_DESCRIPTOR_BOUND");
    const auto count = static_cast<std::size_t>(bytes) / sizeof(proc_fdinfo);
    for (std::size_t index = 0; index < count; ++index) {
      if (descriptors[index].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
      if (++inspected > MaxSocketInspections) fail("MAC_SOCKET_INSPECTION_BOUND");
      socket_fdinfo socket{};
      if (proc_pidfdinfo(process.pid, descriptors[index].proc_fd, PROC_PIDFDSOCKETINFO,
                        &socket, sizeof(socket)) != sizeof(socket)) continue;
      const auto& info = socket.psi;
      if (info.soi_kind != SOCKINFO_TCP || info.soi_family != peer.ss_family ||
          info.soi_type != SOCK_STREAM || info.soi_protocol != IPPROTO_TCP) continue;
      const auto& endpoint = info.soi_proto.pri_tcp.tcpsi_ini;
      if (static_cast<std::uint16_t>(endpoint.insi_lport) != peerPort ||
          static_cast<std::uint16_t>(endpoint.insi_fport) != htons(proxyPort)) continue;
      if (ipv4) {
        if (endpoint.insi_laddr.ina_46.i46a_addr4.s_addr != htonl(INADDR_LOOPBACK) ||
            endpoint.insi_faddr.ina_46.i46a_addr4.s_addr != htonl(INADDR_LOOPBACK)) continue;
      } else if (!IN6_IS_ADDR_LOOPBACK(&endpoint.insi_laddr.ina_6) ||
                 !IN6_IS_ADDR_LOOPBACK(&endpoint.insi_faddr.ina_6)) continue;
      if (macos::alive(process) && tree.contains(process)) { owner = process; return true; }
    }
  }
  return false;
}
void apply_network_policy(std::uint16_t port) {
  if (!port) fail("MAC_PROXY_PORT");
  // No filesystem/keychain realm change and no entitlement-based App Sandbox.
  // Only the already-created private control descriptors and this one TCP
  // destination remain usable; there is no DNS, UDP, alternate local proxy or
  // network daemon socket exception. The policy is inherited on fork/exec.
  const std::string profile = "(version 1)\n(allow default)\n(deny network*)\n"
    "(allow network-outbound (remote tcp \"localhost:" + std::to_string(port) + "\"))\n";
  char* error = nullptr;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  const int result = sandbox_init(profile.c_str(), 0, &error);
  if (error) sandbox_free_error(error);
#pragma clang diagnostic pop
  if (result) fail("MAC_SEATBELT_POLICY");
}
void control_timeouts(int descriptor) {
  timeval timeout{30,0};
  if (setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
      setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)))
    fail("MAC_CONTROL_TIMEOUT");
}
Json worker_ready(const macos::Birth& child) {
  return {{"schema","ki.unrealclaude.macos-worker-ready.v1"},{"pid",child.pid},
    {"seconds",child.seconds},{"microseconds",child.microseconds}};
}
macos::Birth admitted_worker_child(const Json& ready, const macos::Birth& worker) {
  require_keys(ready, {"schema","pid","seconds","microseconds"});
  if (string_field(ready,"schema") != "ki.unrealclaude.macos-worker-ready.v1" ||
      !ready.at("pid").is_number_integer() || !ready.at("seconds").is_number_unsigned() ||
      !ready.at("microseconds").is_number_unsigned()) fail("MAC_WORKER_READY");
  const auto number = ready.at("pid").get<std::int64_t>();
  if (number <= 1 || number > INT32_MAX) fail("MAC_WORKER_PID");
  macos::Birth child; pid_t parent = -1;
  if (!read_birth(static_cast<pid_t>(number), child, &parent) || parent != worker.pid ||
      !macos::alive(worker) || child.seconds != ready.at("seconds").get<std::uint64_t>() ||
      child.microseconds != ready.at("microseconds").get<std::uint64_t>())
    fail("MAC_WORKER_CHILD_CUSTODY");
  return child;
}
int client_worker() {
  const auto parent = macos::birth(getppid());
  macos::require_control_parent(4, parent);
  macos::descriptor_flags(4);
  control_timeouts(4);
  Control control(4);
  const auto frame = control.receive();
  if (frame.type != 1 || frame.channel) fail("MAC_WORKER_BOOT");
  const auto launch = parse_json(std::string(frame.data.begin(), frame.data.end()));
  require_keys(launch, {"schema","boot","proxyPort"});
  if (string_field(launch,"schema") != "ki.unrealclaude.macos-worker.v1" ||
      !launch.at("proxyPort").is_number_integer()) fail("MAC_WORKER_BOOT");
  const auto number = launch.at("proxyPort").get<std::int64_t>();
  if (number < 1 || number > 65535) fail("MAC_WORKER_PORT");
  const auto port = static_cast<std::uint16_t>(number);
  const auto& boot = launch.at("boot");
  validate_boot(boot);
  const auto executable = absolute_path(string_field(boot,"executable"));
  auto environment = boot_environment(boot);
  enforce_transport_environment(environment,port);
  const auto arguments = client_arguments(boot,environment);
  install_signals();
  // Apply before the current native client's first instruction. The helper
  // remains outside this irreversible policy so it can relay through fd3.
  apply_network_policy(port);
  macos::Child child;
  macos::spawn_admitted(child, executable, string_field(boot,"executableSha256"), arguments,
    environment, absolute_path(string_field(boot,"cwd")), {{0,0},{1,1},{2,2}}, false);
  ProcessTree tree(child.process);
  control.send_json(2,0,worker_ready(child.process));
  const auto proceed = control.receive();
  if (proceed.type != 3 || proceed.channel || !proceed.data.empty() ||
      !macos::alive(parent) || getppid() != parent.pid || interrupted) fail("MAC_WORKER_GO");
  macos::resume(child);
  control.send(3,0);
  close(0); close(1); close(2);
  int status = 0;
  const auto started = std::chrono::steady_clock::now();
  try {
    while (!interrupted && macos::alive(parent) && getppid() == parent.pid) {
      tree.snapshot();
      if (macos::collect(child,status,false)) break;
      if (std::chrono::steady_clock::now() - started > std::chrono::hours(2))
        fail("MAC_SESSION_TIME_LIMIT");
      pollfd event{control.descriptor(),POLLIN,0};
      const auto result = poll(&event,1,100);
      if (result < 0 && errno == EINTR) continue;
      if (result < 0) fail("MAC_WORKER_POLL");
      if (event.revents & (POLLHUP|POLLERR|POLLNVAL)) break;
      if (event.revents & POLLIN) {
        const auto command = control.receive();
        if (command.type != 7 || command.channel || !command.data.empty())
          fail("MAC_WORKER_COMMAND");
        break;
      }
    }
    tree.stop();
    if (!child.collected) macos::collect(child,status,true);
    const int code = macos::exit_code(status);
    control.send_json(8,0,{{"code",code},{"signal",WIFSIGNALED(status)?WTERMSIG(status):0}});
    return code;
  } catch (...) { tree.stop(); throw; }
}
struct Channel {
  int fd = -1;
  macos::Birth owner;
  bool readEnded = false, remoteEnded = false, writeEnded = false;
  std::deque<std::vector<std::uint8_t>> pending;
  std::size_t offset = 0, queued = 0;
  std::chrono::steady_clock::time_point active = std::chrono::steady_clock::now();
};
void close_channel(std::map<std::uint32_t,Channel>& channels, std::uint32_t id) {
  const auto found = channels.find(id);
  if (found == channels.end()) return;
  close(found->second.fd); channels.erase(found);
}
Json terminal_receipt(const Frame& frame) {
  if (frame.type != 8 || frame.channel) fail("MAC_WORKER_TERMINAL");
  auto receipt = parse_json(std::string(frame.data.begin(),frame.data.end()));
  require_keys(receipt,{"code","signal"});
  if (!receipt.at("code").is_number_integer() || !receipt.at("signal").is_number_integer() ||
      receipt.at("code").get<std::int64_t>() < 0 || receipt.at("code").get<std::int64_t>() > 255 ||
      receipt.at("signal").get<std::int64_t>() < 0 || receipt.at("signal").get<std::int64_t>() > 128)
    fail("MAC_WORKER_TERMINAL");
  return receipt;
}
}

int macos_worker_command(int argc, char** argv) {
  if (argc == 2 && std::strcmp(argv[1],"--macos-client") == 0) return client_worker();
  return -1;
}

int run_macos_confinement(const Json& boot, Control& control) {
  validate_boot(boot);
  const auto supervisor = macos::birth(getppid());
  macos::require_control_parent(control.descriptor(),supervisor);
  macos::descriptor_flags(control.descriptor());
  control_timeouts(control.descriptor());
  install_signals();
  Descriptor listener, listener6;
  std::uint16_t port = 0;
  // Seatbelt accepts the literal localhost and covers both loopback families.
  // Own both sockets at the same port before granting that destination, so an
  // unrelated IPv6 listener cannot become an alternative path out.
  for (unsigned attempt = 0; attempt < 8; ++attempt) {
    listener.value = socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    listener6.value = socket(AF_INET6,SOCK_STREAM,IPPROTO_TCP);
    if (listener.value < 0 || listener6.value < 0) fail("MAC_PROXY_SOCKET");
    macos::descriptor_flags(listener.value,true);
    macos::descriptor_flags(listener6.value,true);
    int yes = 1;
    if (setsockopt(listener6.value,IPPROTO_IPV6,IPV6_V6ONLY,&yes,sizeof(yes)))
      fail("MAC_PROXY_IPV6_ONLY");
    sockaddr_in address{};
    address.sin_len = sizeof(address); address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener.value,reinterpret_cast<sockaddr*>(&address),sizeof(address)))
      fail("MAC_PROXY_BIND");
    socklen_t length = sizeof(address);
    if (getsockname(listener.value,reinterpret_cast<sockaddr*>(&address),&length) ||
        length != sizeof(address) || address.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
      fail("MAC_PROXY_ADDRESS");
    sockaddr_in6 address6{};
    address6.sin6_len = sizeof(address6); address6.sin6_family = AF_INET6;
    address6.sin6_addr = in6addr_loopback; address6.sin6_port = address.sin_port;
    if (bind(listener6.value,reinterpret_cast<sockaddr*>(&address6),sizeof(address6))) {
      const int error = errno;
      close(listener.value); listener.value = -1;
      close(listener6.value); listener6.value = -1;
      if (error == EADDRINUSE) continue;
      fail("MAC_PROXY_IPV6_BIND");
    }
    if (listen(listener.value,32) || listen(listener6.value,32)) fail("MAC_PROXY_LISTEN");
    port = ntohs(address.sin_port); break;
  }
  if (!port) fail("MAC_PROXY_PORT_ALLOCATION");
  int pair[2];
  if (socketpair(AF_UNIX,SOCK_STREAM,0,pair)) fail("MAC_WORKER_CONTROL");
  Descriptor workerControl(pair[0]), workerEndpoint(pair[1]);
  macos::descriptor_flags(workerControl.value);
  macos::descriptor_flags(workerEndpoint.value);
  control_timeouts(workerControl.value);
  const auto guard = macos_this_executable();
  const auto guardDigest = macos::self_digest();
  macos::Child worker;
  macos::spawn_admitted(worker,guard,guardDigest,{"--macos-client"},
    clean_environment(inherited_environment()),absolute_path(string_field(boot,"cwd")),
    {{0,0},{1,1},{2,2},{workerEndpoint.value,4}},true);
  close(workerEndpoint.value); workerEndpoint.value = -1;
  macos::resume(worker);
  Control privateControl(workerControl.value);
  privateControl.send_json(1,0,{{"schema","ki.unrealclaude.macos-worker.v1"},
    {"boot",boot},{"proxyPort",port}});
  const auto ready = privateControl.receive();
  if (ready.type != 2 || ready.channel) fail("MAC_WORKER_READY");
  const auto native = admitted_worker_child(parse_json(std::string(ready.data.begin(),ready.data.end())),worker.process);
  ProcessTree tree(native);
  privateControl.send(3,0);
  const auto resumed = privateControl.receive();
  if (resumed.type != 3 || resumed.channel || !resumed.data.empty() ||
      !macos::alive(supervisor) || getppid() != supervisor.pid) fail("MAC_WORKER_RESUMED");
  control.send_json(2,0,{{"schema","ki.unrealclaude.confinement-ready.v1"},{"pid",native.pid},
    {"proxyPort",port},{"platform","darwin"},{"isolated",true},{"boundary","macos-seatbelt-native"}});
  std::map<std::uint32_t,Channel> channels;
  std::uint32_t nextChannel = 1;
  std::uint32_t acceptedConnections = 0;
  Json terminal;
  int workerStatus = 0;
  const auto started = std::chrono::steady_clock::now();
  auto lastTreeCheck = started;
  try {
    while (!interrupted && macos::alive(supervisor) && getppid() == supervisor.pid) {
      const auto now = std::chrono::steady_clock::now();
      if (now - started > std::chrono::hours(2)) fail("MAC_SESSION_TIME_LIMIT");
      if (now - lastTreeCheck >= std::chrono::seconds(1)) {
        tree.snapshot(); lastTreeCheck = now;
      }
      std::vector<pollfd> events{{control.descriptor(),POLLIN,0},
                                {listener.value,POLLIN,0},{listener6.value,POLLIN,0},
                                {privateControl.descriptor(),POLLIN,0}};
      std::vector<std::uint32_t> ids;
      for (const auto& pair : channels) {
        short flags = pair.second.readEnded ? 0 : POLLIN;
        if (!pair.second.pending.empty()) flags |= POLLOUT;
        events.push_back({pair.second.fd,flags,0}); ids.push_back(pair.first);
      }
      const int count = poll(events.data(),events.size(),100);
      if (count < 0 && errno == EINTR) continue;
      if (count < 0) fail("MAC_PROXY_POLL");
      if (events[0].revents & (POLLHUP|POLLERR|POLLNVAL)) break;
      if (events[3].revents & POLLIN) {
        terminal = terminal_receipt(privateControl.receive());
        break;
      }
      if (events[3].revents & (POLLHUP|POLLERR|POLLNVAL)) fail("MAC_WORKER_LOST");
      if (events[0].revents & POLLIN) {
        auto frame = control.receive();
        if (frame.type == 7 && frame.channel == 0 && frame.data.empty()) break;
        if (!frame.channel || frame.channel >= nextChannel || frame.type < 4 || frame.type > 6 ||
            (frame.type != 4 && !frame.data.empty())) fail("MAC_CONTROL_CHANNEL");
        const auto found = channels.find(frame.channel);
        if (found != channels.end()) {
          auto& channel = found->second; channel.active = now;
          if (frame.type == 4) {
            if (channel.remoteEnded || channel.queued + frame.data.size() > 1024*1024)
              fail("MAC_CHANNEL_BACKPRESSURE");
            if (!frame.data.empty()) {
              channel.queued += frame.data.size(); channel.pending.push_back(std::move(frame.data));
            }
          } else if (frame.type == 5) {
            if (!frame.data.empty()) fail("MAC_CONTROL_END");
            channel.remoteEnded = true;
          } else {
            if (!frame.data.empty()) fail("MAC_CONTROL_CLOSE");
            close_channel(channels,frame.channel);
          }
        }
      }
      for (std::size_t listenerIndex = 1; listenerIndex <= 2; ++listenerIndex) {
        if (!(events[listenerIndex].revents & POLLIN)) continue;
        sockaddr_storage peer{}; socklen_t size = sizeof(peer);
        Descriptor accepted(accept(events[listenerIndex].fd,reinterpret_cast<sockaddr*>(&peer),&size));
        if (accepted.value >= 0) {
          if (++acceptedConnections > 65536) fail("MAC_PROXY_CONNECTION_BOUND");
          macos::descriptor_flags(accepted.value,true);
          macos::Birth owner;
          const bool ipv4 = peer.ss_family == AF_INET && size == sizeof(sockaddr_in) &&
            reinterpret_cast<const sockaddr_in*>(&peer)->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
          const bool ipv6 = peer.ss_family == AF_INET6 && size == sizeof(sockaddr_in6) &&
            IN6_IS_ADDR_LOOPBACK(&reinterpret_cast<const sockaddr_in6*>(&peer)->sin6_addr);
          if ((ipv4 || ipv6) && channels.size() < MaxChannels &&
              nextChannel <= 65536 && connection_owner(tree,peer,port,owner)) {
            int yes = 1;
            if (setsockopt(accepted.value,IPPROTO_TCP,TCP_NODELAY,&yes,sizeof(yes)) ||
                setsockopt(accepted.value,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof(yes)))
              fail("MAC_PROXY_SOCKET_OPTIONS");
            Channel channel; channel.fd = accepted.value; channel.owner = owner;
            const auto id = nextChannel++;
            channels.emplace(id,std::move(channel)); accepted.value = -1;
            control.send(3,id);
          }
        } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) fail("MAC_PROXY_ACCEPT");
      }
      for (std::size_t index = 0; index < ids.size(); ++index) {
        const auto found = channels.find(ids[index]);
        if (found == channels.end()) continue;
        auto& channel = found->second;
        const auto flags = events[index+4].revents;
        if (!tree.contains(channel.owner) || (flags & (POLLERR|POLLNVAL))) {
          control.send(6,ids[index]); close_channel(channels,ids[index]); continue;
        }
        if (flags & (POLLIN|POLLHUP)) {
          std::vector<std::uint8_t> bytes(16384);
          const auto size = recv(channel.fd,bytes.data(),bytes.size(),0);
          if (size > 0) {
            bytes.resize(static_cast<std::size_t>(size)); control.send(4,ids[index],bytes); channel.active = now;
          } else if (!size) {
            if (!channel.readEnded) { channel.readEnded = true; control.send(5,ids[index]); }
          } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            control.send(6,ids[index]); close_channel(channels,ids[index]); continue;
          }
        }
        if ((flags & POLLOUT) && !channel.pending.empty()) {
          auto& bytes = channel.pending.front();
          const auto size = send(channel.fd,bytes.data()+channel.offset,bytes.size()-channel.offset,0);
          if (size > 0) {
            channel.offset += static_cast<std::size_t>(size); channel.queued -= static_cast<std::size_t>(size);
            channel.active = now;
            if (channel.offset == bytes.size()) { channel.pending.pop_front(); channel.offset = 0; }
          } else if (size < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            control.send(6,ids[index]); close_channel(channels,ids[index]); continue;
          }
        }
        if (channel.remoteEnded && channel.pending.empty() && !channel.writeEnded) {
          shutdown(channel.fd,SHUT_WR); channel.writeEnded = true;
        }
        if ((channel.readEnded && channel.writeEnded) || now-channel.active > std::chrono::minutes(10)) {
          control.send(6,ids[index]); close_channel(channels,ids[index]);
        }
      }
    }
    close(listener.value); listener.value = -1;
    close(listener6.value); listener6.value = -1;
    for (const auto& channel : channels) close(channel.second.fd);
    channels.clear();
    if (terminal.is_null()) {
      try { privateControl.send(7,0); } catch (...) {}
      tree.stop();
      macos::signal_process(worker.process,SIGTERM);
      const auto deadline = std::chrono::steady_clock::now()+std::chrono::seconds(2);
      while (!macos::collect(worker,workerStatus,false) && std::chrono::steady_clock::now()<deadline)
        poll(nullptr,0,20);
      if (!worker.collected) { macos::signal_process(worker.process,SIGKILL); macos::collect(worker,workerStatus,true); }
      terminal = {{"code",1},{"signal",SIGTERM}};
    } else {
      tree.stop();
      macos::collect(worker,workerStatus,true);
      if (!WIFEXITED(workerStatus) || WEXITSTATUS(workerStatus) != terminal.at("code").get<int>())
        fail("MAC_WORKER_EXIT_MISMATCH");
    }
    control.send_json(8,0,terminal);
    return terminal.at("code").get<int>();
  } catch (...) {
    close(listener.value); listener.value = -1;
    close(listener6.value); listener6.value = -1;
    for (const auto& channel : channels) close(channel.second.fd);
    tree.stop();
    try { privateControl.send(7,0); } catch (...) {}
    throw;
  }
}
}
