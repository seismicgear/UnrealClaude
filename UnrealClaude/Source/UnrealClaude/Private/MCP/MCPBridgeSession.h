// Copyright Natali Caggiano. All Rights Reserved.

#pragma once

#include "CoreMinimal.h"
#include "HAL/PlatformProcess.h"

/** Opaque local bearer capability, issued by the editor to one owned child. */
class FMCPBridgeSession
{
public:
	static TSharedPtr<FMCPBridgeSession, ESPMode::ThreadSafe> Create(
		const FString& ProjectDirectory, const TArray<FString>& AllowedTools,
		uint32 Port, FString& OutCapabilityJson);
	~FMCPBridgeSession();

	bool BindProcess(uint32 ProcessId);
	void Revoke();
	bool IsCurrent() const;
	bool IsRetired() const;
	bool Allows(const FString& ToolName) const;
	bool Authenticate(const FString& Bearer, const FString& Project) const;
	const FString& GetSessionId() const { return SessionId; }
	const FString& GetProjectId() const { return ProjectId; }

private:
	FMCPBridgeSession() = default;
	bool IsCurrentLocked() const;
	mutable FCriticalSection Lock;
	FString SessionId;
	FString ProjectId;
	FString ProjectDirectory;
	FString Capability;
	TSet<FString> AllowedTools;
	mutable FProcHandle Process;
	bool bRevoked = false;
	double IssuedAt = 0;
};

/** Shared between request admission, game-thread dispatch and task cancellation. */
struct FMCPExecutionContext
{
	TSharedPtr<FMCPBridgeSession, ESPMode::ThreadSafe> Session;
	TSharedPtr<FMCPExecutionContext, ESPMode::ThreadSafe> Parent;
	FString ToolName;
	double Deadline = 0;
	TAtomic<bool> Cancelled{false};

	bool CanContinue() const;
	void Cancel() { Cancelled.Store(true); }
	bool CanAccess(const TSharedPtr<FMCPExecutionContext, ESPMode::ThreadSafe>& Other) const;
};

/** Propagates authority through existing tool interfaces without changing tool JSON. */
class FMCPInvocationScope
{
public:
	explicit FMCPInvocationScope(TSharedPtr<FMCPExecutionContext, ESPMode::ThreadSafe> InContext);
	~FMCPInvocationScope();
	static TSharedPtr<FMCPExecutionContext, ESPMode::ThreadSafe> Current();
	static bool CanContinue();
	static bool Allows(const FString& ToolName);
	static TSharedPtr<FMCPExecutionContext, ESPMode::ThreadSafe> ForTool(
		const FString& ToolName, uint32 TimeoutMs,
		TSharedPtr<FMCPBridgeSession, ESPMode::ThreadSafe> Session = nullptr, bool bDetachedTask = false);

private:
	TSharedPtr<FMCPExecutionContext, ESPMode::ThreadSafe> Previous;
};
