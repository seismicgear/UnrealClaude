// Copyright Natali Caggiano. All Rights Reserved.

#include "MCPBridgeSession.h"
#include "Misc/Paths.h"
#include "HAL/PlatformTime.h"
#include "Dom/JsonObject.h"
#include "Serialization/JsonSerializer.h"
#include "Serialization/JsonWriter.h"

THIRD_PARTY_INCLUDES_START
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
THIRD_PARTY_INCLUDES_END

namespace
{
	thread_local TSharedPtr<FMCPExecutionContext, ESPMode::ThreadSafe> Invocation;

	FString CanonicalProjectDirectory(const FString& Directory)
	{
		FString Result = FPaths::ConvertRelativePathToFull(Directory);
		FPaths::NormalizeDirectoryName(Result);
		if (!FPaths::CollapseRelativeDirectories(Result))
		{
			return FString();
		}
#if PLATFORM_WINDOWS
		Result.ToLowerInline();
#endif
		return Result;
	}

	FString Hex(const uint8* Data, int32 Size)
	{
		static const TCHAR Digits[] = TEXT("0123456789abcdef");
		FString Result;
		Result.Reserve(Size * 2);
		for (int32 Index = 0; Index < Size; ++Index)
		{
			Result.AppendChar(Digits[Data[Index] >> 4]);
			Result.AppendChar(Digits[Data[Index] & 15]);
		}
		return Result;
	}
}

TSharedPtr<FMCPBridgeSession, ESPMode::ThreadSafe> FMCPBridgeSession::Create(
	const FString& Directory, const TArray<FString>& Tools, uint32 Port, FString& OutCapabilityJson)
{
	OutCapabilityJson.Reset();
	const FString Canonical = CanonicalProjectDirectory(Directory);
	if (Canonical.IsEmpty() || Canonical != CanonicalProjectDirectory(FPaths::ProjectDir()) ||
		Tools.IsEmpty() || Tools.Num() > 256 || Port == 0 || Port > 65535)
	{
		return nullptr;
	}
	uint8 Random[32];
	if (RAND_bytes(Random, sizeof(Random)) != 1)
	{
		OPENSSL_cleanse(Random, sizeof(Random));
		return nullptr;
	}
	TSharedPtr<FMCPBridgeSession, ESPMode::ThreadSafe> Session = MakeShareable(new FMCPBridgeSession());
	Session->SessionId = FGuid::NewGuid().ToString(EGuidFormats::Digits).ToLower();
	Session->ProjectDirectory = Canonical;
	Session->IssuedAt = FPlatformTime::Seconds();
	Session->Capability = Hex(Random, sizeof(Random));
	OPENSSL_cleanse(Random, sizeof(Random));
	const FTCHARToUTF8 ProjectBytes(*(TEXT("ki.unreal.project.v1\n") + Canonical));
	uint8 Digest[SHA256_DIGEST_LENGTH];
	SHA256(reinterpret_cast<const uint8*>(ProjectBytes.Get()), ProjectBytes.Length(), Digest);
	Session->ProjectId = Hex(Digest, sizeof(Digest));
	for (const FString& Tool : Tools)
	{
		if (Tool.IsEmpty() || Tool.Len() > 128 || Tool.Contains(TEXT("*")))
		{
			return nullptr;
		}
		Session->AllowedTools.Add(Tool);
	}
	TSharedRef<FJsonObject> Json = MakeShared<FJsonObject>();
	Json->SetStringField(TEXT("schema"), TEXT("ki.unreal.bridge-session.v1"));
	Json->SetStringField(TEXT("url"), FString::Printf(TEXT("http://127.0.0.1:%u"), Port));
	Json->SetStringField(TEXT("sessionId"), Session->SessionId);
	Json->SetStringField(TEXT("projectId"), Session->ProjectId);
	Json->SetStringField(TEXT("capability"), Session->Capability);
	const TSharedRef<TJsonWriter<TCHAR, TCondensedJsonPrintPolicy<TCHAR>>> Writer =
		TJsonWriterFactory<TCHAR, TCondensedJsonPrintPolicy<TCHAR>>::Create(&OutCapabilityJson);
	if (!FJsonSerializer::Serialize(Json, Writer))
	{
		return nullptr;
	}
	return Session;
}

FMCPBridgeSession::~FMCPBridgeSession()
{
	Revoke();
}

bool FMCPBridgeSession::BindProcess(uint32 ProcessId)
{
	FScopeLock Guard(&Lock);
	if (bRevoked || Process.IsValid() || FPlatformTime::Seconds() - IssuedAt > 30 ||
		ProcessId == 0 || ProcessId == FPlatformProcess::GetCurrentProcessId())
	{
		return false;
	}
	Process = FPlatformProcess::OpenProcess(ProcessId);
	if (!Process.IsValid() || !FPlatformProcess::IsProcRunning(Process))
	{
		if (Process.IsValid()) FPlatformProcess::CloseProc(Process);
		Process = FProcHandle();
		bRevoked = true;
		return false;
	}
	return true;
}

void FMCPBridgeSession::Revoke()
{
	FScopeLock Guard(&Lock);
	bRevoked = true;
	if (Process.IsValid())
	{
		FPlatformProcess::CloseProc(Process);
		Process = FProcHandle();
	}
	if (!Capability.IsEmpty())
	{
		OPENSSL_cleanse(Capability.GetCharArray().GetData(), Capability.GetCharArray().Num() * sizeof(TCHAR));
		Capability.Reset();
	}
}

bool FMCPBridgeSession::IsCurrentLocked() const
{
	return !bRevoked && Process.IsValid() && FPlatformProcess::IsProcRunning(Process) &&
		ProjectDirectory == CanonicalProjectDirectory(FPaths::ProjectDir());
}

bool FMCPBridgeSession::IsCurrent() const
{
	FScopeLock Guard(&Lock);
	return IsCurrentLocked();
}

bool FMCPBridgeSession::IsRetired() const
{
	FScopeLock Guard(&Lock);
	return bRevoked || (Process.IsValid() ? !FPlatformProcess::IsProcRunning(Process) :
		FPlatformTime::Seconds() - IssuedAt > 30);
}

bool FMCPBridgeSession::Allows(const FString& ToolName) const
{
	FScopeLock Guard(&Lock);
	return IsCurrentLocked() && AllowedTools.Contains(ToolName);
}

bool FMCPBridgeSession::Authenticate(const FString& Bearer, const FString& Project) const
{
	FScopeLock Guard(&Lock);
	if (Bearer.Len() != 71 || Capability.Len() != 64 || Project != ProjectId ||
		!Bearer.StartsWith(TEXT("Bearer "), ESearchCase::CaseSensitive) || !IsCurrentLocked())
	{
		return false;
	}
	const FString Supplied = Bearer.RightChop(7);
	return CRYPTO_memcmp(*Supplied, *Capability, 64 * sizeof(TCHAR)) == 0;
}

bool FMCPExecutionContext::CanContinue() const
{
	return !Cancelled.Load() && FPlatformTime::Seconds() < Deadline &&
		(!Parent.IsValid() || Parent->CanContinue()) &&
		(!Session.IsValid() || Session->Allows(ToolName));
}

bool FMCPExecutionContext::CanAccess(const TSharedPtr<FMCPExecutionContext, ESPMode::ThreadSafe>& Other) const
{
	return CanContinue() && (!Session.IsValid() ||
		(Other.IsValid() && Other->Session == Session && Session->IsCurrent()));
}

FMCPInvocationScope::FMCPInvocationScope(TSharedPtr<FMCPExecutionContext, ESPMode::ThreadSafe> InContext)
	: Previous(Invocation)
{
	Invocation = MoveTemp(InContext);
}

FMCPInvocationScope::~FMCPInvocationScope()
{
	Invocation = MoveTemp(Previous);
}

TSharedPtr<FMCPExecutionContext, ESPMode::ThreadSafe> FMCPInvocationScope::Current()
{
	return Invocation;
}

bool FMCPInvocationScope::CanContinue()
{
	return !Invocation.IsValid() || Invocation->CanContinue();
}

bool FMCPInvocationScope::Allows(const FString& ToolName)
{
	return CanContinue() && (!Invocation.IsValid() || !Invocation->Session.IsValid() || Invocation->Session->Allows(ToolName));
}

TSharedPtr<FMCPExecutionContext, ESPMode::ThreadSafe> FMCPInvocationScope::ForTool(
	const FString& ToolName, uint32 TimeoutMs, TSharedPtr<FMCPBridgeSession, ESPMode::ThreadSafe> Session, bool bDetachedTask)
{
	const bool bIncomingRequest = Session.IsValid();
	if ((!bIncomingRequest && !Allows(ToolName)) || TimeoutMs == 0 || TimeoutMs > 600000)
	{
		return nullptr;
	}
	if (!Session.IsValid() && Invocation.IsValid()) Session = Invocation->Session;
	if (Session.IsValid() && !Session->Allows(ToolName)) return nullptr;
	auto Context = MakeShared<FMCPExecutionContext, ESPMode::ThreadSafe>();
	if (!bIncomingRequest && !bDetachedTask) Context->Parent = Invocation;
	Context->Session = MoveTemp(Session);
	Context->ToolName = ToolName;
	Context->Deadline = FPlatformTime::Seconds() + static_cast<double>(TimeoutMs) / 1000.0;
	return Context;
}
