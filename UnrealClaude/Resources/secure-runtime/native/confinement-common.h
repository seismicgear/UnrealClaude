// Copyright Natali Caggiano. All Rights Reserved.
#pragma once
#include "vendor/nlohmann/json.hpp"
#include <cstdint>
#include <filesystem>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

namespace kiuc {
using Json = nlohmann::json;
namespace fs = std::filesystem;
constexpr std::size_t MaxFrame = 65536;
constexpr std::size_t MaxChannels = 64;
struct Frame { std::uint8_t type; std::uint32_t channel; std::vector<std::uint8_t> data; };

class Control {
 public:
  explicit Control(int descriptor);
  int descriptor() const { return descriptor_; }
  Frame receive();
  void send(std::uint8_t type, std::uint32_t channel, const std::vector<std::uint8_t>& data = {});
  void send_json(std::uint8_t type, std::uint32_t channel, const Json& value);
 private:
  int descriptor_;
  std::mutex output_;
};

[[noreturn]] void fail(const char* code);
Json parse_json(const std::string& text);
Json read_json(const fs::path& file, std::size_t limit = MaxFrame);
std::string string_field(const Json& value, const char* key, std::size_t limit = 32768);
void require_keys(const Json& value, const std::vector<std::string>& keys);
void require_digest(const std::string& digest);
fs::path absolute_path(const std::string& value);
void require_protected_path(const fs::path& path, bool directory);
std::string sha256_file(const fs::path& path);
std::string sha256_descriptor(int descriptor);
std::string read_pinned_entry(const fs::path& path, const std::string& expectedDigest);
std::map<std::string,std::string> inherited_environment();
std::map<std::string,std::string> clean_environment(const std::map<std::string,std::string>& environment);
std::map<std::string,std::string> boot_environment(const Json& boot);
void validate_boot(const Json& boot);
void enforce_transport_environment(std::map<std::string,std::string>& env, std::uint16_t port);
std::vector<std::string> client_arguments(const Json& boot, const std::map<std::string,std::string>& enforcedEnvironment);

#ifdef _WIN32
int run_windows_confinement(const Json& boot, Control& control);
int windows_service_command(int argc, char** argv);
int launch_windows_bootstrap(const Json& config, const fs::path& configFile);
int launch_windows_bridge_relay(const fs::path& runtime, const std::string& runtimeSha256,
  const fs::path& entry, const std::string& entrySha256, const std::string& proxyURL);
#elif defined(__APPLE__)
void require_macos_hardened_guard();
fs::path macos_this_executable();
int launch_macos_bootstrap(const Json& config, const fs::path& configFile);
int run_macos_confinement(const Json& boot, Control& control);
int macos_worker_command(int argc, char** argv);
int launch_macos_bridge_relay(const fs::path& runtime, const std::string& runtimeSha256,
  const fs::path& entry, const std::string& entrySha256, const std::string& proxyURL);
#else
int run_linux_confinement(const Json& boot, Control& control);
#endif
}
