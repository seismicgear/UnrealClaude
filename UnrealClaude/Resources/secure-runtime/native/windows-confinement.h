// Copyright Natali Caggiano. All Rights Reserved.
#pragma once
#include "confinement-common.h"

#ifdef _WIN32
namespace kiuc {
// The ordinary user client never receives WFP policy-write or service job handles.
int run_windows_confinement(const Json& boot, Control& control);
int windows_service_command(int argc, char** argv);
int launch_windows_bootstrap(const Json& config, const fs::path& configFile);
int launch_windows_bridge_relay(const fs::path& runtime, const std::string& runtimeSha256, const fs::path& entry, const std::string& entrySha256, const std::string& proxyURL);
}
#endif
