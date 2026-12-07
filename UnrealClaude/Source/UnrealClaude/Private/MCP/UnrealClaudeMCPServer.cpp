// Copyright Natali Caggiano. All Rights Reserved.

#include "UnrealClaudeMCPServer.h"
#include "MCPLoopbackSocketAdmission.h"
#include "MCPToolRegistry.h"
#include "MCPResponseFormatter.h"
#include "UnrealClaudeModule.h"
#include "UnrealClaudeConstants.h"
#include "HttpServerModule.h"
#include "IHttpRouter.h"
#include "HttpServerRequest.h"
#include "HttpServerResponse.h"
#include "Dom/JsonObject.h"
#include "Serialization/JsonSerializer.h"
#include "Serialization/JsonWriter.h"
#include "Misc/ConfigCacheIni.h"
#include "Misc/Parse.h"
#include "SocketSubsystem.h"
#include "Sockets.h"
#include "IPAddress.h"

namespace
{
	bool SingleHeader(const FHttpServerRequest& Request, const TCHAR* Name, FString& Value)
	{
		bool Found = false;
		for (const auto& Header : Request.Headers)
		{
			if (Header.Key.Equals(Name, ESearchCase::IgnoreCase))
			{
				if (Found || Header.Value.Num() != 1) return false;
				Value = Header.Value[0];
				if (Value.Contains(TEXT("\r")) || Value.Contains(TEXT("\n"))) return false;
				Found = true;
			}
		}
		return Found;
	}

	bool HasHeader(const FHttpServerRequest& Request, const TCHAR* Name)
	{
		for (const auto& Header : Request.Headers)
		{
			if (Header.Key.Equals(Name, ESearchCase::IgnoreCase)) return true;
		}
		return false;
	}

	// Admission uses the actual bound listener, including a router another plugin
	// may have created first. No credentials or HTTP bytes are sent by this check.
	bool IsExclusiveLoopbackListener(uint32 Port)
	{
		if (!IsMCPProcessListenerLoopbackOnly(Port)) return false;
		ISocketSubsystem* Sockets = ISocketSubsystem::Get(PLATFORM_SOCKETSUBSYSTEM);
		if (!Sockets) return false;
		TArray<TSharedPtr<FInternetAddr>> Addresses;
		if (!Sockets->GetLocalAdapterAddresses(Addresses) || Addresses.Num() > 64) return false;
		TSharedRef<FInternetAddr> Loopback = Sockets->CreateInternetAddr();
		bool Valid = false;
		Loopback->SetIp(TEXT("127.0.0.1"), Valid);
		if (!Valid) return false;
		Addresses.Insert(Loopback, 0);
		for (int32 Index = 0; Index < Addresses.Num(); ++Index)
		{
			if (!Addresses[Index].IsValid()) return false;
			const FString Ip = Addresses[Index]->ToString(false);
			if (Index > 0 && (Ip.StartsWith(TEXT("127.")) || Ip == TEXT("::1"))) continue;
			TSharedRef<FInternetAddr> Address = Addresses[Index]->Clone();
			Address->SetPort(Port);
			FSocket* Socket = Sockets->CreateSocket(NAME_Stream, TEXT("UnrealClaude listener admission"), Address->GetProtocolType());
			if (!Socket) return false;
			Socket->SetNonBlocking(true);
			Socket->Connect(*Address);
			Socket->Wait(ESocketWaitConditions::WaitForWrite, FTimespan::FromMilliseconds(100));
			const ESocketConnectionState State = Socket->GetConnectionState();
			Socket->Close();
			Sockets->DestroySocket(Socket);
			if ((Index == 0 && State != SCS_Connected) || (Index > 0 && State != SCS_ConnectionError)) return false;
			// Kernel socket tuples cover every interface; one actual non-loopback refusal
			// is sufficient here and does not multiply startup delay by adapter count.
			if (Index > 0) return true;
		}
		return true;
	}
}

FUnrealClaudeMCPServer::FUnrealClaudeMCPServer()
	: bIsRunning(false)
	, ServerPort(UnrealClaudeConstants::MCPServer::DefaultPort)
{
	ToolRegistry = MakeShared<FMCPToolRegistry>();
}

FUnrealClaudeMCPServer::~FUnrealClaudeMCPServer()
{
	Stop();
}

bool FUnrealClaudeMCPServer::Start(uint32 Port)
{
	if (bIsRunning)
	{
		UE_LOG(LogUnrealClaude, Warning, TEXT("MCP Server is already running on port %d"), ServerPort);
		return true;
	}

	if (!IsInGameThread() || !GConfig || Port == 0 || Port > 65535)
	{
		return false;
	}
	ServerPort = Port;

	FHttpServerModule& HttpServerModule = FHttpServerModule::Get();

	// Force the one listener's actual engine bind, without changing other ports
	// or persisting configuration into the project. Bind failures are fatal.
	TArray<FString> OriginalOverrides;
	GConfig->GetArray(TEXT("HTTPServer.Listeners"), TEXT("ListenerOverrides"), OriginalOverrides, GEngineIni);
	TArray<FString> Overrides;
	Overrides.Add(FString::Printf(TEXT("(Port=%u,BindAddress=127.0.0.1,ReuseAddressAndPort=false)"), ServerPort));
	for (const FString& Entry : OriginalOverrides)
	{
		uint32 OverridePort = 0;
		if (!FParse::Value(*Entry, TEXT("Port="), OverridePort) || OverridePort != ServerPort) Overrides.Add(Entry);
	}
	GConfig->SetArray(TEXT("HTTPServer.Listeners"), TEXT("ListenerOverrides"), Overrides, GEngineIni);
	HttpServerModule.StartAllListeners();
	HttpRouter = HttpServerModule.GetHttpRouter(ServerPort, true);
	GConfig->SetArray(TEXT("HTTPServer.Listeners"), TEXT("ListenerOverrides"), OriginalOverrides, GEngineIni);
	if (!HttpRouter.IsValid())
	{
		UE_LOG(LogUnrealClaude, Error, TEXT("Failed to get HTTP router for port %d"), ServerPort);
		return false;
	}

	if (!IsExclusiveLoopbackListener(ServerPort))
	{
		HttpRouter.Reset();
		UE_LOG(LogUnrealClaude, Error, TEXT("MCP listener did not establish an exclusive loopback boundary"));
		return false;
	}
	SetupRoutes();
	if (!ListToolsHandle.IsValid() || !ExecuteToolHandle.IsValid() || !StatusHandle.IsValid())
	{
		bIsRunning = true;
		Stop();
		return false;
	}

	bIsRunning = true;

	if (ToolRegistry.IsValid())
	{
		ToolRegistry->StartTaskQueue();
	}

	UE_LOG(LogUnrealClaude, Log, TEXT("Authenticated MCP Server started on http://127.0.0.1:%d"), ServerPort);
	UE_LOG(LogUnrealClaude, Log, TEXT("  GET  /mcp/tools      - List available tools"));
	UE_LOG(LogUnrealClaude, Log, TEXT("  POST /mcp/tool/{name} - Execute a tool"));
	UE_LOG(LogUnrealClaude, Log, TEXT("  GET  /mcp/status     - Server status"));

	return true;
}

void FUnrealClaudeMCPServer::Stop()
{
	const bool WasRunning = bIsRunning.Exchange(false);
	{
		FScopeLock Guard(&SessionsLock);
		for (const auto& Entry : Sessions) Entry.Value->Revoke();
		Sessions.Empty();
	}
	if (!WasRunning)
	{
		return;
	}

	// Stop the async task queue first
	if (ToolRegistry.IsValid())
	{
		ToolRegistry->StopTaskQueue();
	}

	if (HttpRouter.IsValid())
	{
		if (ListToolsHandle.IsValid())
		{
			HttpRouter->UnbindRoute(ListToolsHandle);
		}
		if (ExecuteToolHandle.IsValid())
		{
			HttpRouter->UnbindRoute(ExecuteToolHandle);
		}
		if (StatusHandle.IsValid())
		{
			HttpRouter->UnbindRoute(StatusHandle);
		}
	}

	bIsRunning = false;
	HttpRouter.Reset();
	UE_LOG(LogUnrealClaude, Log, TEXT("MCP Server stopped"));
}

TSharedPtr<FMCPBridgeSession, ESPMode::ThreadSafe> FUnrealClaudeMCPServer::CreateBridgeSession(
	const FString& ProjectDirectory, const TArray<FString>& AllowedTools, FString& OutCapabilityJson)
{
	OutCapabilityJson.Reset();
	FScopeLock Guard(&SessionsLock);
	if (!bIsRunning || !ToolRegistry.IsValid()) return nullptr;
	for (auto It = Sessions.CreateIterator(); It; ++It)
	{
		if (It.Value()->IsRetired()) It.RemoveCurrent();
	}
	if (Sessions.Num() >= 16) return nullptr;
	for (const FString& Tool : AllowedTools)
	{
		if (!ToolRegistry->HasTool(Tool)) return nullptr;
	}
	auto Session = FMCPBridgeSession::Create(ProjectDirectory, AllowedTools, ServerPort, OutCapabilityJson);
	if (Session.IsValid()) Sessions.Add(Session->GetSessionId(), Session);
	return Session;
}

TSharedPtr<FMCPBridgeSession, ESPMode::ThreadSafe> FUnrealClaudeMCPServer::AdmitRequest(
	const FHttpServerRequest& Request, const FString& ToolName)
{
	if (!bIsRunning || !Request.PeerAddress.IsValid() || Request.PeerAddress->ToString(false) != TEXT("127.0.0.1") ||
		Request.QueryParams.Num() != 0 || Request.Body.Num() > UnrealClaudeConstants::MCPServer::MaxRequestBodySize ||
		HasHeader(Request, TEXT("Content-Encoding")) || HasHeader(Request, TEXT("Transfer-Encoding")) || HasHeader(Request, TEXT("Upgrade")) ||
		HasHeader(Request, TEXT("Origin")) || HasHeader(Request, TEXT("Referer")) || HasHeader(Request, TEXT("Sec-Fetch-Site"))) return nullptr;
	FString Host, Authorization, SessionId, ProjectId, ContentLength;
	if (!SingleHeader(Request, TEXT("Host"), Host) || Host != FString::Printf(TEXT("127.0.0.1:%u"), ServerPort) ||
		!SingleHeader(Request, TEXT("Content-Length"), ContentLength) || ContentLength != FString::FromInt(Request.Body.Num()) ||
		!SingleHeader(Request, TEXT("Authorization"), Authorization) ||
		!SingleHeader(Request, TEXT("X-Unreal-Session"), SessionId) ||
		!SingleHeader(Request, TEXT("X-Unreal-Project"), ProjectId)) return nullptr;
	FScopeLock Guard(&SessionsLock);
	const auto* Session = Sessions.Find(SessionId);
	if (!Session || !(*Session)->Authenticate(Authorization, ProjectId) ||
		(!ToolName.IsEmpty() && !(*Session)->Allows(ToolName))) return nullptr;
	return *Session;
}

void FUnrealClaudeMCPServer::SetupRoutes()
{
	if (!HttpRouter.IsValid())
	{
		return;
	}

	ListToolsHandle = HttpRouter->BindRoute(
		FHttpPath(TEXT("/mcp/tools")),
		EHttpServerRequestVerbs::VERB_GET,
		FHttpRequestHandler::CreateRaw(this, &FUnrealClaudeMCPServer::HandleListTools)
	);

	ExecuteToolHandle = HttpRouter->BindRoute(
		FHttpPath(TEXT("/mcp/tool")),
		EHttpServerRequestVerbs::VERB_POST,
		FHttpRequestHandler::CreateRaw(this, &FUnrealClaudeMCPServer::HandleExecuteTool)
	);

	StatusHandle = HttpRouter->BindRoute(
		FHttpPath(TEXT("/mcp/status")),
		EHttpServerRequestVerbs::VERB_GET,
		FHttpRequestHandler::CreateRaw(this, &FUnrealClaudeMCPServer::HandleStatus)
	);
}

bool FUnrealClaudeMCPServer::HandleListTools(const FHttpServerRequest& Request, const FHttpResultCallback& OnComplete)
{
	const auto Session = AdmitRequest(Request);
	if (!Session.IsValid() || Request.FullPath.GetPath() != TEXT("/mcp/tools") || Request.Body.Num() != 0)
	{
		OnComplete(CreateErrorResponse(TEXT("MCP bridge authorization required"), EHttpServerResponseCodes::Forbidden));
		return true;
	}
	TSharedPtr<FJsonObject> ResponseJson = MakeShared<FJsonObject>();

	TArray<TSharedPtr<FJsonValue>> ToolsArray;

	if (ToolRegistry.IsValid())
	{
		TArray<FMCPToolInfo> Tools = ToolRegistry->GetAllTools();
		for (const FMCPToolInfo& Tool : Tools)
		{
			if (!Session->Allows(Tool.Name)) continue;
			TSharedPtr<FJsonObject> ToolJson = MakeShared<FJsonObject>();
			ToolJson->SetStringField(TEXT("name"), Tool.Name);
			ToolJson->SetStringField(TEXT("description"), Tool.Description);

			TArray<TSharedPtr<FJsonValue>> ParamsArray;
			for (const FMCPToolParameter& Param : Tool.Parameters)
			{
				TSharedPtr<FJsonObject> ParamJson = MakeShared<FJsonObject>();
				ParamJson->SetStringField(TEXT("name"), Param.Name);
				ParamJson->SetStringField(TEXT("type"), Param.Type);
				ParamJson->SetStringField(TEXT("description"), Param.Description);
				ParamJson->SetBoolField(TEXT("required"), Param.bRequired);
				if (!Param.DefaultValue.IsEmpty())
				{
					ParamJson->SetStringField(TEXT("default"), Param.DefaultValue);
				}
				ParamsArray.Add(MakeShared<FJsonValueObject>(ParamJson));
			}
			ToolJson->SetArrayField(TEXT("parameters"), ParamsArray);

			TSharedPtr<FJsonObject> AnnotationsJson = MakeShared<FJsonObject>();
			AnnotationsJson->SetBoolField(TEXT("readOnlyHint"), Tool.Annotations.bReadOnlyHint);
			AnnotationsJson->SetBoolField(TEXT("destructiveHint"), Tool.Annotations.bDestructiveHint);
			AnnotationsJson->SetBoolField(TEXT("idempotentHint"), Tool.Annotations.bIdempotentHint);
			AnnotationsJson->SetBoolField(TEXT("openWorldHint"), Tool.Annotations.bOpenWorldHint);
			ToolJson->SetObjectField(TEXT("annotations"), AnnotationsJson);

			ToolsArray.Add(MakeShared<FJsonValueObject>(ToolJson));
		}
	}

	ResponseJson->SetArrayField(TEXT("tools"), ToolsArray);

	FString JsonString;
	TSharedRef<TJsonWriter<>> Writer = TJsonWriterFactory<>::Create(&JsonString);
	FJsonSerializer::Serialize(ResponseJson.ToSharedRef(), Writer);

	OnComplete(CreateJsonResponse(JsonString));
	return true;
}

bool FUnrealClaudeMCPServer::HandleExecuteTool(const FHttpServerRequest& Request, const FHttpResultCallback& OnComplete)
{
	FString RelativePath = Request.RelativePath.GetPath();

	FString ToolName;
	if (RelativePath.StartsWith(TEXT("/mcp/tool/")))
	{
		ToolName = RelativePath.RightChop(10); // Remove "/mcp/tool/"
	}
	else if (RelativePath.StartsWith(TEXT("/")))
	{
		ToolName = RelativePath.RightChop(1);
	}
	else
	{
		ToolName = RelativePath;
	}

	if (ToolName.IsEmpty() || ToolName.Len() > 128 || Request.FullPath.GetPath() != TEXT("/mcp/tool/") + ToolName)
	{
		OnComplete(CreateErrorResponse(TEXT("Tool name not specified. Use POST /mcp/tool/{toolname}"), EHttpServerResponseCodes::BadRequest));
		return true;
	}
	const auto Session = AdmitRequest(Request, ToolName);
	FString ContentType;
	if (!Session.IsValid() || !SingleHeader(Request, TEXT("Content-Type"), ContentType) || ContentType != TEXT("application/json"))
	{
		OnComplete(CreateErrorResponse(TEXT("MCP bridge authorization required"), EHttpServerResponseCodes::Forbidden));
		return true;
	}

	TSharedPtr<FJsonObject> ParamsJson;
	if (Request.Body.Num() > UnrealClaudeConstants::MCPServer::MaxRequestBodySize)
	{
		UE_LOG(LogUnrealClaude, Warning, TEXT("Request body too large: %d bytes (max %d)"), Request.Body.Num(), UnrealClaudeConstants::MCPServer::MaxRequestBodySize);
		OnComplete(CreateErrorResponse(TEXT("Request body too large"), EHttpServerResponseCodes::BadRequest));
		return true;
	}
	if (Request.Body.Num() > 0)
	{
		if (Request.Body.Contains(0))
		{
			OnComplete(CreateErrorResponse(TEXT("Invalid JSON body"), EHttpServerResponseCodes::BadRequest));
			return true;
		}
		// Ensure null-termination for safe string conversion
		TArray<uint8> NullTerminatedBody = Request.Body;
		NullTerminatedBody.Add(0);
		FString BodyString = UTF8_TO_TCHAR(reinterpret_cast<const char*>(NullTerminatedBody.GetData()));

		TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(BodyString);
		if (!FJsonSerializer::Deserialize(Reader, ParamsJson) || !ParamsJson.IsValid())
		{
			UE_LOG(LogUnrealClaude, Warning, TEXT("Rejected malformed MCP JSON body"));
			OnComplete(CreateErrorResponse(TEXT("Invalid JSON body"), EHttpServerResponseCodes::BadRequest));
			return true;
		}
	}
	else
	{
		ParamsJson = MakeShared<FJsonObject>();
	}

	if (!ToolRegistry.IsValid())
	{
		OnComplete(CreateErrorResponse(TEXT("Tool registry not initialized"), EHttpServerResponseCodes::ServerError));
		return true;
	}

	FMCPToolResult Result = ToolRegistry->ExecuteTool(ToolName, ParamsJson.ToSharedRef(), Session);

	TSharedPtr<FJsonObject> ResponseJson = UnrealClaude::MCP::BuildToolResultJson(Result);

	FString JsonString;
	TSharedRef<TJsonWriter<>> Writer = TJsonWriterFactory<>::Create(&JsonString);
	FJsonSerializer::Serialize(ResponseJson.ToSharedRef(), Writer);

	EHttpServerResponseCodes Code = Result.bSuccess ? EHttpServerResponseCodes::Ok : EHttpServerResponseCodes::BadRequest;
	OnComplete(CreateJsonResponse(JsonString, Code));
	return true;
}

bool FUnrealClaudeMCPServer::HandleStatus(const FHttpServerRequest& Request, const FHttpResultCallback& OnComplete)
{
	const auto Session = AdmitRequest(Request);
	if (!Session.IsValid() || Request.FullPath.GetPath() != TEXT("/mcp/status") || Request.Body.Num() != 0)
	{
		OnComplete(CreateErrorResponse(TEXT("MCP bridge authorization required"), EHttpServerResponseCodes::Forbidden));
		return true;
	}
	TSharedPtr<FJsonObject> ResponseJson = MakeShared<FJsonObject>();

	ResponseJson->SetStringField(TEXT("status"), TEXT("running"));
	ResponseJson->SetNumberField(TEXT("port"), ServerPort);
	ResponseJson->SetStringField(TEXT("version"), TEXT("1.0.0"));
	ResponseJson->SetNumberField(TEXT("toolCount"), ToolRegistry.IsValid() ? ToolRegistry->GetAllTools().Num() : 0);

	if (ToolRegistry.IsValid())
	{
		TArray<TSharedPtr<FJsonValue>> ToolsArray;
		for (const FMCPToolInfo& ToolInfo : ToolRegistry->GetAllTools())
		{
			if (!Session->Allows(ToolInfo.Name)) continue;
			TSharedPtr<FJsonObject> ToolObj = MakeShared<FJsonObject>();
			ToolObj->SetStringField(TEXT("name"), ToolInfo.Name);
			ToolObj->SetStringField(TEXT("description"), ToolInfo.Description);
			ToolsArray.Add(MakeShared<FJsonValueObject>(ToolObj));
		}
		ResponseJson->SetArrayField(TEXT("tools"), ToolsArray);
	}

	ResponseJson->SetStringField(TEXT("projectName"), FApp::GetProjectName());
	ResponseJson->SetStringField(TEXT("engineVersion"), FEngineVersion::Current().ToString());

	FString JsonString;
	TSharedRef<TJsonWriter<>> Writer = TJsonWriterFactory<>::Create(&JsonString);
	FJsonSerializer::Serialize(ResponseJson.ToSharedRef(), Writer);

	OnComplete(CreateJsonResponse(JsonString));
	return true;
}

TUniquePtr<FHttpServerResponse> FUnrealClaudeMCPServer::CreateJsonResponse(const FString& JsonContent, EHttpServerResponseCodes Code)
{
	TUniquePtr<FHttpServerResponse> Response = FHttpServerResponse::Create(JsonContent, TEXT("application/json"));
	Response->Code = Code;

	Response->Headers.Add(TEXT("Cache-Control"), { TEXT("no-store") });
	Response->Headers.Add(TEXT("X-Content-Type-Options"), { TEXT("nosniff") });

	return Response;
}

TUniquePtr<FHttpServerResponse> FUnrealClaudeMCPServer::CreateErrorResponse(const FString& Message, EHttpServerResponseCodes Code)
{
	TSharedPtr<FJsonObject> ErrorJson = UnrealClaude::MCP::BuildErrorEnvelopeJson(Message);

	FString JsonString;
	TSharedRef<TJsonWriter<>> Writer = TJsonWriterFactory<>::Create(&JsonString);
	FJsonSerializer::Serialize(ErrorJson.ToSharedRef(), Writer);

	return CreateJsonResponse(JsonString, Code);
}

