// Copyright Natali Caggiano. All Rights Reserved.
#pragma once

#include "CoreMinimal.h"

/** Public owner-provisioned pins. No private key or session credential belongs here. */
struct FUnrealClaudeSecureBootstrap
{
	FString ConfigurationFile;
	FString GuardExecutable;
	FString GuardSha256;
	FString NodeExecutable;
	FString NodeSha256;
	FString BootstrapFile;
	FString BootstrapSha256;
	FString BootstrapLockSha256;
	FString AuthorityDirectory;
	FString ReleaseDirectory;

	/** Reads protected independent custody and hashes the actual launch files. Never starts a process. */
	static bool Load(const FString& ProjectDirectory, FUnrealClaudeSecureBootstrap& Out, FString& Error);
	FString Arguments() const;
};
