// Copyright Natali Caggiano. All Rights Reserved.
#pragma once
#include "CoreMinimal.h"

/** Reads kernel-owned socket state for this process; never sends a request. */
bool IsMCPProcessListenerLoopbackOnly(uint32 Port);
