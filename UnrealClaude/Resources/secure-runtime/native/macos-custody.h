// Copyright Natali Caggiano. All Rights Reserved.
#pragma once
#include "confinement-common.h"
#include <sys/types.h>
#include <utility>

namespace kiuc::macos {
struct Birth {
  pid_t pid = -1;
  std::uint64_t seconds = 0;
  std::uint64_t microseconds = 0;
  uid_t uid = 0;
};
Birth birth(pid_t pid);
bool alive(const Birth& process);
void signal_process(const Birth& process, int signal);
void require_pipe(int descriptor);
void require_control_parent(int descriptor, const Birth& parent);
void descriptor_flags(int descriptor, bool nonblocking = false);
std::string self_digest();

// All children start suspended. Admission compares the loaded code signature
// with the fully hashed opened image before any instruction is resumed.
struct Child {
  Birth process;
  bool collected = false;
  Child() = default;
  Child(const Child&) = delete;
  Child& operator=(const Child&) = delete;
  ~Child();
};
void spawn_admitted(Child& child, const fs::path& image,
                    const std::string& sha256,
                    const std::vector<std::string>& arguments,
                    const std::map<std::string, std::string>& environment,
                    const fs::path& workingDirectory,
                    const std::vector<std::pair<int, int>>& descriptors,
                    bool requireHardenedRuntime);
void resume(const Child& child);
int collect(Child& child, int& status, bool wait);
int exit_code(int status);
}
