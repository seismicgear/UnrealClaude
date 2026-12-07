// Copyright Natali Caggiano. All Rights Reserved.
#include "UnrealClaudeSecureBootstrap.h"
#include "Dom/JsonObject.h"
#include "HAL/FileManager.h"
#include "HAL/PlatformMisc.h"
#include "Misc/EngineVersion.h"
#include "Misc/FileHelper.h"
#include "Misc/Paths.h"
#include "Serialization/JsonReader.h"
#include "Serialization/JsonSerializer.h"

THIRD_PARTY_INCLUDES_START
#include <openssl/evp.h>
#if PLATFORM_WINDOWS
#include "Windows/AllowWindowsPlatformTypes.h"
#include <windows.h>
#include <aclapi.h>
#include "Windows/HideWindowsPlatformTypes.h"
#else
#include <sys/stat.h>
#include <unistd.h>
#endif
THIRD_PARTY_INCLUDES_END

namespace
{
bool CanonicalAbsolute(const FString& Input, FString& Output)
{
	if (Input.IsEmpty() || FPaths::IsRelative(Input) || Input.Contains(TEXT("\"")) ||
		Input.Contains(TEXT("\r")) || Input.Contains(TEXT("\n")))
	{
		return false;
	}
	for (TCHAR Character : Input) if (Character == 0) return false;
	Output = Input;
	FPaths::NormalizeFilename(Output);
	if (!FPaths::CollapseRelativeDirectories(Output)) return false;
	while (Output.EndsWith(TEXT("/")) && Output.Len() > 1 && !Output.EndsWith(TEXT(":/"))) Output.LeftChopInline(1);
	return !Output.StartsWith(TEXT("//"));
}

bool Within(const FString& Path, const FString& Directory)
{
#if PLATFORM_WINDOWS
	constexpr ESearchCase::Type Case = ESearchCase::IgnoreCase;
#else
	constexpr ESearchCase::Type Case = ESearchCase::CaseSensitive;
#endif
	return Path.Equals(Directory, Case) || Path.StartsWith(Directory + TEXT("/"), Case);
}

bool ProtectedComponent(const FString& Path, bool bDirectory, bool bAncestor = false)
{
#if PLATFORM_WINDOWS
	const DWORD Attributes = GetFileAttributesW(*Path);
	if (Attributes == INVALID_FILE_ATTRIBUTES || (Attributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
		((Attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != bDirectory) return false;
	HANDLE File = CreateFileW(*Path, READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
		nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | (bDirectory ? FILE_FLAG_BACKUP_SEMANTICS : 0), nullptr);
	if (File == INVALID_HANDLE_VALUE) return false;
	PSID Owner = nullptr;
	PACL Dacl = nullptr;
	PSECURITY_DESCRIPTOR Descriptor = nullptr;
	const DWORD Result = GetSecurityInfo(File, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
		&Owner, nullptr, &Dacl, nullptr, &Descriptor);
	bool bAllowed = Result == ERROR_SUCCESS && Owner && Dacl;
	HANDLE Token = nullptr;
	TArray<uint8> TokenStorage;
	if (bAllowed && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &Token))
	{
		DWORD Needed = 0;
		GetTokenInformation(Token, TokenUser, nullptr, 0, &Needed);
		TokenStorage.SetNumUninitialized(Needed);
		bAllowed = Needed > 0 && GetTokenInformation(Token, TokenUser, TokenStorage.GetData(), Needed, &Needed);
	}
	else bAllowed = false;
	BYTE SystemSid[SECURITY_MAX_SID_SIZE], AdminSid[SECURITY_MAX_SID_SIZE];
	DWORD SystemSize = sizeof(SystemSid), AdminSize = sizeof(AdminSid);
	BYTE InstallerSid[SECURITY_MAX_SID_SIZE];
	DWORD InstallerSize = sizeof(InstallerSid), DomainSize = 256;
	WCHAR Domain[256];
	SID_NAME_USE SidUse;
	const bool bInstallerKnown = LookupAccountNameW(nullptr, L"NT SERVICE\\TrustedInstaller", InstallerSid,
		&InstallerSize, Domain, &DomainSize, &SidUse) != 0;
	bAllowed = bAllowed && CreateWellKnownSid(WinLocalSystemSid, nullptr, SystemSid, &SystemSize) &&
		CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, AdminSid, &AdminSize);
	auto Trusted = [&](PSID Sid)
	{
		return IsValidSid(Sid) && (EqualSid(Sid, reinterpret_cast<TOKEN_USER*>(TokenStorage.GetData())->User.Sid) ||
			EqualSid(Sid, SystemSid) || EqualSid(Sid, AdminSid) || (bInstallerKnown && EqualSid(Sid, InstallerSid)));
	};
	if (bAllowed) bAllowed = Trusted(Owner);
	const DWORD Dangerous = FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE | WRITE_DAC |
		WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL | (bAncestor ? 0 : FILE_WRITE_DATA | FILE_APPEND_DATA);
	for (DWORD Index = 0; bAllowed && Index < Dacl->AceCount; ++Index)
	{
		void* RawAce = nullptr;
		if (!GetAce(Dacl, Index, &RawAce)) { bAllowed = false; break; }
		const ACE_HEADER* Header = static_cast<ACE_HEADER*>(RawAce);
		if ((Header->AceFlags & INHERIT_ONLY_ACE) != 0) continue;
		if (Header->AceType == ACCESS_ALLOWED_ACE_TYPE)
		{
			const ACCESS_ALLOWED_ACE* Ace = static_cast<ACCESS_ALLOWED_ACE*>(RawAce);
			if ((Ace->Mask & Dangerous) != 0 && !Trusted(const_cast<DWORD*>(&Ace->SidStart))) bAllowed = false;
		}
		else if (Header->AceType != ACCESS_DENIED_ACE_TYPE && Header->AceType != SYSTEM_AUDIT_ACE_TYPE)
		{
			// Conditional/object ACLs require explicit provisioning; never guess their write authority.
			bAllowed = false;
		}
	}
	if (Token) CloseHandle(Token);
	if (Descriptor) LocalFree(Descriptor);
	CloseHandle(File);
	return bAllowed;
#else
	struct stat Info;
	FTCHARToUTF8 Utf8(*Path);
	if (lstat(Utf8.Get(), &Info) != 0 || S_ISLNK(Info.st_mode)) return false;
	if (bDirectory ? !S_ISDIR(Info.st_mode) : !S_ISREG(Info.st_mode)) return false;
	return (Info.st_uid == geteuid() || Info.st_uid == 0) && (Info.st_mode & (S_IWGRP | S_IWOTH)) == 0 &&
		(bDirectory || Info.st_nlink == 1);
#endif
}

bool ProtectedPath(const FString& Path, bool bDirectory)
{
	if (!ProtectedComponent(Path, bDirectory)) return false;
	FString Parent = FPaths::GetPath(Path);
	while (!Parent.IsEmpty() && Parent != Path)
	{
#if PLATFORM_WINDOWS
		if (Parent.Len() == 2 && Parent[1] == TEXT(':')) Parent += TEXT("/");
#endif
		if (!ProtectedComponent(Parent, true, true)) return false;
#if PLATFORM_WINDOWS
		if (Parent.Len() == 3 && Parent[1] == TEXT(':') && Parent[2] == TEXT('/')) break;
#endif
		const FString Next = FPaths::GetPath(Parent);
		if (Next == Parent || Next.IsEmpty()) break;
		Parent = Next;
	}
	return true;
}

bool Digest(const FString& File, const FString& Expected)
{
	TUniquePtr<FArchive> Reader(IFileManager::Get().CreateFileReader(*File));
	if (!Reader || Reader->TotalSize() < 1 || Reader->TotalSize() > 1024LL * 1024 * 1024) return false;
	EVP_MD_CTX* Context = EVP_MD_CTX_new();
	if (!Context) return false;
	bool bGood = EVP_DigestInit_ex(Context, EVP_sha256(), nullptr) == 1;
	uint8 Buffer[65536];
	while (bGood && Reader->Tell() < Reader->TotalSize())
	{
		const int64 Length = FMath::Min<int64>(sizeof(Buffer), Reader->TotalSize() - Reader->Tell());
		Reader->Serialize(Buffer, Length);
		bGood = !Reader->IsError() && EVP_DigestUpdate(Context, Buffer, static_cast<size_t>(Length)) == 1;
	}
	uint8 Hash[EVP_MAX_MD_SIZE];
	unsigned int Length = 0;
	bGood = bGood && EVP_DigestFinal_ex(Context, Hash, &Length) == 1 && Length == 32;
	EVP_MD_CTX_free(Context);
	return bGood && BytesToHex(Hash, 32).ToLower() == Expected;
}

bool HexDigest(const FString& Value)
{
	if (Value.Len() != 64) return false;
	for (TCHAR C : Value) if (!((C >= TEXT('0') && C <= TEXT('9')) || (C >= TEXT('a') && C <= TEXT('f')))) return false;
	return true;
}

bool UniqueFlatKeys(const FString& Text)
{
	TSet<FString> Keys;
	for (int32 I = 0; I < Text.Len(); ++I)
	{
		if (Text[I] != TEXT('"')) continue;
		const int32 Start = ++I;
		bool Escaped = false;
		while (I < Text.Len())
		{
			if (Text[I] == TEXT('\\')) { Escaped = true; I += 2; continue; }
			if (Text[I] == TEXT('"')) break;
			++I;
		}
		if (I >= Text.Len()) return false;
		int32 Next = I + 1;
		while (Next < Text.Len() && FChar::IsWhitespace(Text[Next])) ++Next;
		if (Next < Text.Len() && Text[Next] == TEXT(':'))
		{
			const FString Key = Text.Mid(Start, I - Start);
			if (Escaped || Keys.Contains(Key)) return false;
			Keys.Add(Key);
		}
	}
	return true;
}
}

bool FUnrealClaudeSecureBootstrap::Load(const FString& ProjectDirectory, FUnrealClaudeSecureBootstrap& Out, FString& Error)
{
	Out = FUnrealClaudeSecureBootstrap();
	Error = TEXT("Independent UnrealClaude launcher custody is missing or invalid.");
	FString Project;
	if (!CanonicalAbsolute(FPaths::ConvertRelativePathToFull(ProjectDirectory), Project) ||
		!CanonicalAbsolute(FPlatformMisc::GetEnvironmentVariable(TEXT("KI_UNREALCLAUDE_BOOTSTRAP_FILE")), Out.ConfigurationFile) ||
		Within(Out.ConfigurationFile, Project) || !ProtectedPath(Out.ConfigurationFile, false)) return false;
	const int64 ConfigSize = IFileManager::Get().FileSize(*Out.ConfigurationFile);
	FString Text;
	if (ConfigSize < 1 || ConfigSize > 16384 || !FFileHelper::LoadFileToString(Text, *Out.ConfigurationFile) || !UniqueFlatKeys(Text)) return false;
	TSharedPtr<FJsonObject> Json;
	const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(Text);
	if (!FJsonSerializer::Deserialize(Reader, Json) || !Json.IsValid() || Json->Values.Num() != 13) return false;
	auto Read = [&](const TCHAR* Name, FString& Value)
	{
		return Json->TryGetStringField(Name, Value) && !Value.IsEmpty();
	};
	FString Schema, Platform, Architecture, EngineVersion;
	if (!Read(TEXT("schema"), Schema) || Schema != TEXT("ki.unrealclaude.bootstrap.v1") ||
		!Read(TEXT("platform"), Platform) || !Read(TEXT("architecture"), Architecture) || !Read(TEXT("unrealVersion"), EngineVersion) ||
		!Read(TEXT("guardExecutable"), Out.GuardExecutable) || !Read(TEXT("guardSha256"), Out.GuardSha256) ||
		!Read(TEXT("nodeExecutable"), Out.NodeExecutable) || !Read(TEXT("nodeSha256"), Out.NodeSha256) ||
		!Read(TEXT("bootstrapFile"), Out.BootstrapFile) || !Read(TEXT("bootstrapSha256"), Out.BootstrapSha256) ||
		!Read(TEXT("bootstrapLockSha256"), Out.BootstrapLockSha256) ||
		!Read(TEXT("authorityDirectory"), Out.AuthorityDirectory) || !Read(TEXT("releaseDirectory"), Out.ReleaseDirectory)) return false;
#if PLATFORM_WINDOWS
	if (Platform != TEXT("win32")) return false;
#elif PLATFORM_LINUX
	if (Platform != TEXT("linux")) return false;
#elif PLATFORM_MAC
	if (Platform != TEXT("darwin")) return false;
#else
	return false;
#endif
#if PLATFORM_CPU_ARM_FAMILY
	if (Architecture != TEXT("arm64")) return false;
#else
	if (Architecture != TEXT("x64")) return false;
#endif
	const FEngineVersion& Engine = FEngineVersion::Current();
	if (EngineVersion != FString::Printf(TEXT("%d.%d.%d"), Engine.GetMajor(), Engine.GetMinor(), Engine.GetPatch())) return false;
	for (FString* Path : { &Out.GuardExecutable, &Out.NodeExecutable, &Out.BootstrapFile, &Out.AuthorityDirectory, &Out.ReleaseDirectory })
	{
		FString Canonical;
		if (!CanonicalAbsolute(*Path, Canonical)) return false;
		*Path = MoveTemp(Canonical);
	}
	if (!HexDigest(Out.GuardSha256) || !HexDigest(Out.NodeSha256) || !HexDigest(Out.BootstrapSha256) || !HexDigest(Out.BootstrapLockSha256)) return false;
	for (const FString* Independent : { &Out.ConfigurationFile, &Out.GuardExecutable, &Out.NodeExecutable, &Out.BootstrapFile, &Out.AuthorityDirectory })
	{
		if (Within(*Independent, Out.ReleaseDirectory) || Within(*Independent, Project)) return false;
	}
	if (!ProtectedPath(Out.GuardExecutable, false) || !ProtectedPath(Out.NodeExecutable, false) ||
		!ProtectedPath(Out.BootstrapFile, false) || !ProtectedPath(Out.AuthorityDirectory, true) ||
		!Digest(Out.GuardExecutable, Out.GuardSha256) || !Digest(Out.NodeExecutable, Out.NodeSha256) ||
		!Digest(Out.BootstrapFile, Out.BootstrapSha256)) return false;
	Error.Empty();
	return true;
}

FString FUnrealClaudeSecureBootstrap::Arguments() const
{
	// Only protected public paths and a public digest appear on the process command line.
	return FString::Printf(TEXT("--bootstrap \"%s\" --lock-sha256 %s"), *ConfigurationFile, *BootstrapLockSha256);
}
