// Copyright Natali Caggiano. All Rights Reserved.

#include "ClaudeCodeRunner.h"
#include "UnrealClaudeSecureBootstrap.h"
#include "Interfaces/IPluginManager.h"
#include "Misc/ScopeLock.h"
#include "UnrealClaudeModule.h"
#include "UnrealClaudeConstants.h"
#include "ProjectContext.h"
#include "MCP/UnrealClaudeMCPServer.h"
#include "MCP/MCPToolRegistry.h"
#include "MCP/MCPTaskQueue.h"
#include "HAL/PlatformProcess.h"
#include "HAL/FileManager.h"
#include "Misc/Paths.h"
#include "Misc/App.h"
#include "Misc/FileHelper.h"
#include "Misc/Base64.h"
#include "Async/Async.h"
#include "Serialization/JsonReader.h"
#include "Serialization/JsonSerializer.h"
#include "Serialization/JsonWriter.h"
#include "Dom/JsonObject.h"

FClaudeCodeRunner::FClaudeCodeRunner()
	: Thread(nullptr)
	, bIsExecuting(false)
	, ReadPipe(nullptr)
	, WritePipe(nullptr)
	, StdInReadPipe(nullptr)
	, StdInWritePipe(nullptr)
{
}

FClaudeCodeRunner::~FClaudeCodeRunner()
{
	// Revoke authority before waiting on the worker or touching process handles.
	Cancel();

	// Wait for thread to exit BEFORE touching handles
	if (Thread)
	{
		Thread->Kill(true);
		delete Thread;
		Thread = nullptr;
	}

	// NOW safe to cleanup handles (thread has exited)
	CleanupHandles();
}

void FClaudeCodeRunner::CleanupHandles()
{
	RevokeBridgeSession();
	if (!BridgeCapabilityJson.IsEmpty())
	{
		FMemory::Memzero(BridgeCapabilityJson.GetCharArray().GetData(), BridgeCapabilityJson.Len() * sizeof(TCHAR));
		BridgeCapabilityJson.Empty();
	}
	FScopeLock ProcessGuard(&ProcessLock);
	if (ReadPipe || WritePipe)
	{
		FPlatformProcess::ClosePipe(ReadPipe, WritePipe);
		ReadPipe = nullptr;
		WritePipe = nullptr;
	}
	if (StdInReadPipe || StdInWritePipe)
	{
		FPlatformProcess::ClosePipe(StdInReadPipe, StdInWritePipe);
		StdInReadPipe = nullptr;
		StdInWritePipe = nullptr;
	}
	if (ProcessHandle.IsValid())
	{
		FPlatformProcess::CloseProc(ProcessHandle);
		ProcessHandle = FProcHandle();
	}
}

bool FClaudeCodeRunner::IsClaudeAvailable()
{
	FString ClaudePath = GetClaudePath();
	return !ClaudePath.IsEmpty();
}

FString FClaudeCodeRunner::GetClaudePath()
{
	// UI availability only. PrepareLaunch independently admits all protected paths and digests.
	const FString Configuration = FPlatformMisc::GetEnvironmentVariable(TEXT("KI_UNREALCLAUDE_BOOTSTRAP_FILE"));
	if (Configuration.IsEmpty() || FPaths::IsRelative(Configuration)) return FString();
	const int64 Size = IFileManager::Get().FileSize(*Configuration);
	if (Size < 1 || Size > 16384) return FString();
	FString Text;
	TSharedPtr<FJsonObject> Json;
	if (!FFileHelper::LoadFileToString(Text, *Configuration) ||
		!FJsonSerializer::Deserialize(TJsonReaderFactory<>::Create(Text), Json) || !Json.IsValid()) return FString();
	FString Guard;
	return Json->TryGetStringField(TEXT("guardExecutable"), Guard) && FPaths::FileExists(Guard) ? Guard : FString();
}

bool FClaudeCodeRunner::ExecuteAsync(
	const FClaudeRequestConfig& Config,
	FOnClaudeResponse OnComplete,
	FOnClaudeProgress OnProgress)
{
	// Use atomic compare-exchange for thread-safe check-and-set
	bool Expected = false;
	if (!bIsExecuting.CompareExchange(Expected, true))
	{
		UE_LOG(LogUnrealClaude, Warning, TEXT("Claude is already executing a request"));
		return false;
	}

	if (!IsClaudeAvailable())
	{
		bIsExecuting = false;
		OnComplete.ExecuteIfBound(TEXT("Configure the independently installed UnrealClaude launcher before starting a request."), false);
		return false;
	}

	// Clean up old thread if exists (from previous completed execution)
	if (Thread)
	{
		Thread->Kill(true);
		delete Thread;
		Thread = nullptr;
	}

	CurrentConfig = Config;
	StopTaskCounter.Reset();
	FString AdmissionError;
	if (!PrepareLaunch(AdmissionError))
	{
		CleanupHandles();
		bIsExecuting = false;
		OnComplete.ExecuteIfBound(AdmissionError, false);
		return false;
	}
	OnCompleteDelegate = OnComplete;
	OnProgressDelegate = OnProgress;

	// Start the execution thread
	Thread = FRunnableThread::Create(this, TEXT("ClaudeCodeRunner"), 0, TPri_Normal);

	if (!Thread)
	{
		CleanupHandles();
		bIsExecuting = false;
		return false;
	}
	return true;
}

bool FClaudeCodeRunner::ExecuteSync(const FClaudeRequestConfig& Config, FString& OutResponse)
{
	// Editor HTTP and tool effects run on the game thread. Blocking that thread would deadlock admission.
	if (IsInGameThread())
	{
		OutResponse = TEXT("Editor requests must use ExecuteAsync on the game thread.");
		return false;
	}
	bool Expected = false;
	if (!bIsExecuting.CompareExchange(Expected, true))
	{
		OutResponse = TEXT("Claude is already executing a request.");
		return false;
	}
	if (Thread)
	{
		Thread->WaitForCompletion();
		delete Thread;
		Thread = nullptr;
	}
	CurrentConfig = Config;
	OnCompleteDelegate.Unbind();
	OnProgressDelegate.Unbind();
	StopTaskCounter.Reset();
	Init();
	const bool Success = PrepareLaunch(OutResponse) && ExecuteProcess(OutResponse);
	CleanupHandles();
	bIsExecuting = false;
	return Success;
}

static FString GetPluginDirectory()
{
	const TSharedPtr<IPlugin> Plugin = IPluginManager::Get().FindPlugin(TEXT("UnrealClaude"));
	return Plugin.IsValid() ? FPaths::ConvertRelativePathToFull(Plugin->GetBaseDir()) : FString();
}

void FClaudeCodeRunner::RevokeBridgeSession()
{
	FScopeLock Guard(&SessionLock);
	if (BridgeSession.IsValid()) BridgeSession->Revoke();
}

void FClaudeCodeRunner::TerminateChild()
{
	FScopeLock Guard(&ProcessLock);
	if (ProcessHandle.IsValid()) FPlatformProcess::TerminateProc(ProcessHandle, true);
}

bool FClaudeCodeRunner::IsChildRunning()
{
	FScopeLock Guard(&ProcessLock);
	return ProcessHandle.IsValid() && FPlatformProcess::IsProcRunning(ProcessHandle);
}

bool FClaudeCodeRunner::PrepareLaunch(FString& Error)
{
	Bootstrap = MakeUnique<FUnrealClaudeSecureBootstrap>();
	const FString Project = FPaths::ConvertRelativePathToFull(FPaths::ProjectDir());
	if (!FUnrealClaudeSecureBootstrap::Load(Project, *Bootstrap, Error)) return false;
	FString WorkingDirectory = CurrentConfig.WorkingDirectory.IsEmpty() ? Project :
		FPaths::ConvertRelativePathToFull(CurrentConfig.WorkingDirectory);
	FPaths::NormalizeDirectoryName(WorkingDirectory);
	FString CanonicalProject = Project;
	FPaths::NormalizeDirectoryName(CanonicalProject);
	FPaths::CollapseRelativeDirectories(WorkingDirectory);
	FPaths::CollapseRelativeDirectories(CanonicalProject);
#if PLATFORM_WINDOWS
	const bool SameProject = WorkingDirectory.Equals(CanonicalProject, ESearchCase::IgnoreCase);
#else
	const bool SameProject = WorkingDirectory == CanonicalProject;
#endif
	if (!SameProject || GetPluginDirectory().IsEmpty() || !FUnrealClaudeModule::IsAvailable())
	{
		Error = TEXT("The launched client must remain bound to this editor project.");
		return false;
	}
	CurrentConfig.WorkingDirectory = CanonicalProject;
	const TSharedPtr<FUnrealClaudeMCPServer> Server = FUnrealClaudeModule::Get().GetMCPServer();
	if (!Server.IsValid() || !Server->GetToolRegistry().IsValid())
	{
		Error = TEXT("The authenticated editor listener is unavailable.");
		return false;
	}
	TArray<FString> AllowedOperations;
	for (const FMCPToolInfo& Tool : Server->GetToolRegistry()->GetAllTools()) AllowedOperations.Add(Tool.Name);
	FScopeLock Guard(&SessionLock);
	BridgeSession = Server->CreateBridgeSession(CanonicalProject, AllowedOperations, BridgeCapabilityJson);
	if (!BridgeSession.IsValid())
	{
		Error = TEXT("Could not issue a project-bound bridge session.");
		return false;
	}
	LaunchSessionId = BridgeSession->GetSessionId();
	Error.Empty();
	return true;
}

FString FClaudeCodeRunner::BuildStreamJsonPayload(const FString& TextPrompt, const TArray<FString>& ImagePaths)
{
	using namespace UnrealClaudeConstants::ClipboardImage;

	// Pre-compute expected directory once for all images
	FString ExpectedDir = FPaths::ConvertRelativePathToFull(
		FPaths::Combine(FPaths::ProjectSavedDir(), TEXT("UnrealClaude"), TEXT("screenshots")));

	// Build content blocks array
	TArray<TSharedPtr<FJsonValue>> ContentArray;

	// Text content block (system context + user message)
	if (!TextPrompt.IsEmpty())
	{
		TSharedPtr<FJsonObject> TextBlock = MakeShared<FJsonObject>();
		TextBlock->SetStringField(TEXT("type"), TEXT("text"));
		TextBlock->SetStringField(TEXT("text"), TextPrompt);
		ContentArray.Add(MakeShared<FJsonValueObject>(TextBlock));
	}

	// Image content blocks (base64-encoded PNGs)
	int32 EncodedCount = 0;
	int64 TotalImageBytes = 0;
	const int32 MaxCount = FMath::Min(ImagePaths.Num(), MaxImagesPerMessage);

	for (int32 i = 0; i < MaxCount; ++i)
	{
		const FString& ImagePath = ImagePaths[i];
		if (ImagePath.IsEmpty())
		{
			continue;
		}

		FString FullImagePath = FPaths::ConvertRelativePathToFull(ImagePath);

		if (FullImagePath.Contains(TEXT("..")))
		{
			UE_LOG(LogUnrealClaude, Warning, TEXT("Rejecting image path with traversal: %s"), *FullImagePath);
			continue;
		}
		if (!FullImagePath.StartsWith(ExpectedDir))
		{
			UE_LOG(LogUnrealClaude, Warning, TEXT("Rejecting image path outside screenshots directory: %s"), *FullImagePath);
			continue;
		}
		if (!FPaths::FileExists(FullImagePath))
		{
			UE_LOG(LogUnrealClaude, Warning, TEXT("Attached image file no longer exists: %s"), *FullImagePath);
			continue;
		}

		const int64 FileSize = IFileManager::Get().FileSize(*FullImagePath);
		if (FileSize > MaxImageFileSize)
		{
			UE_LOG(LogUnrealClaude, Warning, TEXT("Image file too large for base64 encoding: %s (%lld bytes, max %lld)"),
				*FullImagePath, FileSize, MaxImageFileSize);
			continue;
		}

		if (TotalImageBytes + FileSize > MaxTotalImagePayloadSize)
		{
			UE_LOG(LogUnrealClaude, Warning, TEXT("Skipping image (total payload would exceed %lld bytes): %s"),
				MaxTotalImagePayloadSize, *FullImagePath);
			continue;
		}

		TArray<uint8> ImageData;
		if (!FFileHelper::LoadFileToArray(ImageData, *FullImagePath))
		{
			UE_LOG(LogUnrealClaude, Warning, TEXT("Failed to load image file for base64 encoding: %s"), *FullImagePath);
			continue;
		}

		FString Base64ImageData = FBase64::Encode(ImageData);
		TotalImageBytes += FileSize;

		TSharedPtr<FJsonObject> Source = MakeShared<FJsonObject>();
		Source->SetStringField(TEXT("type"), TEXT("base64"));
		Source->SetStringField(TEXT("media_type"), TEXT("image/png"));
		Source->SetStringField(TEXT("data"), Base64ImageData);

		TSharedPtr<FJsonObject> ImageBlock = MakeShared<FJsonObject>();
		ImageBlock->SetStringField(TEXT("type"), TEXT("image"));
		ImageBlock->SetObjectField(TEXT("source"), Source);
		ContentArray.Add(MakeShared<FJsonValueObject>(ImageBlock));

		EncodedCount++;
		UE_LOG(LogUnrealClaude, Log, TEXT("Base64 encoded image [%d]: %s (%d bytes -> %d chars)"),
			EncodedCount, *FullImagePath, ImageData.Num(), Base64ImageData.Len());
	}

	if (EncodedCount > 0)
	{
		UE_LOG(LogUnrealClaude, Log, TEXT("Encoded %d image(s), total %lld bytes"), EncodedCount, TotalImageBytes);
	}

	// Build the inner message object: {"role":"user","content":[...]}
	TSharedPtr<FJsonObject> Message = MakeShared<FJsonObject>();
	Message->SetStringField(TEXT("role"), TEXT("user"));
	Message->SetArrayField(TEXT("content"), ContentArray);

	// Build the outer SDKUserMessage envelope: {"type":"user","message":{...}}
	TSharedPtr<FJsonObject> Envelope = MakeShared<FJsonObject>();
	Envelope->SetStringField(TEXT("type"), TEXT("user"));
	Envelope->SetObjectField(TEXT("message"), Message);

	// Serialize to condensed JSON (single line for NDJSON)
	FString JsonLine;
	TSharedRef<TJsonWriter<TCHAR, TCondensedJsonPrintPolicy<TCHAR>>> Writer =
		TJsonWriterFactory<TCHAR, TCondensedJsonPrintPolicy<TCHAR>>::Create(&JsonLine);
	FJsonSerializer::Serialize(Envelope.ToSharedRef(), Writer);
	Writer->Close();

	// NDJSON requires newline termination
	JsonLine += TEXT("\n");

	UE_LOG(LogUnrealClaude, Log, TEXT("Built stream-json payload: %d chars (images: %d)"),
		JsonLine.Len(), EncodedCount);

	return JsonLine;
}

FString FClaudeCodeRunner::ParseStreamJsonOutput(const FString& RawOutput)
{
	// Stream-json output is NDJSON: one JSON object per line
	// We look for the "result" message which contains the final response text
	// Format: {"type":"result","result":"the text response",...}
	// Fallback: accumulate text from "assistant" content blocks

	TArray<FString> Lines;
	RawOutput.ParseIntoArrayLines(Lines);

	// First pass: check for refusal (must take priority) and look for result message
	FString FoundResultText;
	for (const FString& Line : Lines)
	{
		if (Line.IsEmpty())
		{
			continue;
		}

		TSharedPtr<FJsonObject> JsonObj;
		TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(Line);
		if (!FJsonSerializer::Deserialize(Reader, JsonObj) || !JsonObj.IsValid())
		{
			continue;
		}

		FString Type;
		if (!JsonObj->TryGetStringField(TEXT("type"), Type))
		{
			continue;
		}

		// Check for refusal in assistant messages (stop_reason in message object)
		if (Type == TEXT("assistant"))
		{
			const TSharedPtr<FJsonObject>* MessageObj;
			if (JsonObj->TryGetObjectField(TEXT("message"), MessageObj))
			{
				FString StopReason;
				if ((*MessageObj)->TryGetStringField(TEXT("stop_reason"), StopReason) && StopReason == TEXT("refusal"))
				{
					UE_LOG(LogUnrealClaude, Warning, TEXT("ParseStreamJsonOutput: Detected refusal in assistant message"));
					return TEXT("Error: Response refused by content safety filter. Please rephrase your request.");
				}
			}
		}

		// Check for refusal in result events (stop_reason at top level)
		if (Type == TEXT("result"))
		{
			FString StopReason;
			if (JsonObj->TryGetStringField(TEXT("stop_reason"), StopReason) && StopReason == TEXT("refusal"))
			{
				UE_LOG(LogUnrealClaude, Warning, TEXT("ParseStreamJsonOutput: Detected refusal in result event"));
				return TEXT("Error: Response refused by content safety filter. Please rephrase your request.");
			}

			// Not a refusal — save the result text for later
			JsonObj->TryGetStringField(TEXT("result"), FoundResultText);
		}
	}

	// Return the result text if found (no refusal detected)
	if (!FoundResultText.IsEmpty())
	{
		UE_LOG(LogUnrealClaude, Log, TEXT("Parsed stream-json result: %d chars"), FoundResultText.Len());
		return FoundResultText;
	}

	// Fallback: accumulate text from assistant content blocks
	FString AccumulatedText;
	for (const FString& Line : Lines)
	{
		if (Line.IsEmpty())
		{
			continue;
		}

		TSharedPtr<FJsonObject> JsonObj;
		TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(Line);
		if (!FJsonSerializer::Deserialize(Reader, JsonObj) || !JsonObj.IsValid())
		{
			continue;
		}

		FString Type;
		if (!JsonObj->TryGetStringField(TEXT("type"), Type))
		{
			continue;
		}

		if (Type == TEXT("assistant"))
		{
			const TSharedPtr<FJsonObject>* MessageObj;
			if (JsonObj->TryGetObjectField(TEXT("message"), MessageObj))
			{
				const TArray<TSharedPtr<FJsonValue>>* ContentArray;
				if ((*MessageObj)->TryGetArrayField(TEXT("content"), ContentArray))
				{
					for (const TSharedPtr<FJsonValue>& ContentValue : *ContentArray)
					{
						const TSharedPtr<FJsonObject>* ContentObj;
						if (ContentValue->TryGetObject(ContentObj))
						{
							FString ContentType;
							if ((*ContentObj)->TryGetStringField(TEXT("type"), ContentType) && ContentType == TEXT("text"))
							{
								FString Text;
								if ((*ContentObj)->TryGetStringField(TEXT("text"), Text))
								{
									AccumulatedText += Text;
								}
							}
						}
					}
				}
			}
		}
	}

	if (!AccumulatedText.IsEmpty())
	{
		UE_LOG(LogUnrealClaude, Log, TEXT("Parsed stream-json from assistant blocks: %d chars"), AccumulatedText.Len());
		return AccumulatedText;
	}

	// Last resort: return a user-friendly error instead of raw NDJSON
	UE_LOG(LogUnrealClaude, Warning, TEXT("Failed to parse stream-json output (%d chars)"), RawOutput.Len());
	return TEXT("Error: Failed to parse Claude's response. Check the Output Log for details.");
}

void FClaudeCodeRunner::ParseAndEmitNdjsonLine(const FString& JsonLine)
{
	if (JsonLine.IsEmpty())
	{
		return;
	}

	TSharedPtr<FJsonObject> JsonObj;
	TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(JsonLine);
	if (!FJsonSerializer::Deserialize(Reader, JsonObj) || !JsonObj.IsValid())
	{
		UE_LOG(LogUnrealClaude, Verbose, TEXT("NDJSON: Skipping a non-JSON line (%d chars)"), JsonLine.Len());
		return;
	}

	FString Type;
	if (!JsonObj->TryGetStringField(TEXT("type"), Type))
	{
		UE_LOG(LogUnrealClaude, Verbose, TEXT("NDJSON: Line missing 'type' field"));
		return;
	}

	UE_LOG(LogUnrealClaude, Log, TEXT("NDJSON Event: type=%s"), *Type);

	if (Type == TEXT("system"))
	{
		// Session init event
		FString Subtype;
		JsonObj->TryGetStringField(TEXT("subtype"), Subtype);
		FString SessionId;
		JsonObj->TryGetStringField(TEXT("session_id"), SessionId);

		UE_LOG(LogUnrealClaude, Log, TEXT("NDJSON System: subtype=%s, session_id=%s"), *Subtype, *SessionId);

		if (CurrentConfig.OnStreamEvent.IsBound())
		{
			FClaudeStreamEvent Event;
			Event.Type = EClaudeStreamEventType::SessionInit;
			Event.SessionId = SessionId;
			Event.RawJson = JsonLine;
			FOnClaudeStreamEvent EventDelegate = CurrentConfig.OnStreamEvent;
			AsyncTask(ENamedThreads::GameThread, [EventDelegate, Event]()
			{
				EventDelegate.ExecuteIfBound(Event);
			});
		}
	}
	else if (Type == TEXT("assistant"))
	{
		// Assistant message with content blocks
		const TSharedPtr<FJsonObject>* MessageObj;
		if (!JsonObj->TryGetObjectField(TEXT("message"), MessageObj))
		{
			UE_LOG(LogUnrealClaude, Warning, TEXT("NDJSON: assistant message missing 'message' field"));
			return;
		}

		// Check for stop_reason: "refusal" - streaming classifiers intervened
		FString StopReason;
		(*MessageObj)->TryGetStringField(TEXT("stop_reason"), StopReason);
		if (StopReason == TEXT("refusal"))
		{
			UE_LOG(LogUnrealClaude, Warning, TEXT("NDJSON: Streaming refusal detected (stop_reason=refusal)"));

			bRefusalDetected.Store(true);
			AccumulatedResponseText.Empty();

			if (CurrentConfig.OnStreamEvent.IsBound())
			{
				FClaudeStreamEvent Event;
				Event.Type = EClaudeStreamEventType::Refusal;
				Event.StopReason = StopReason;
				Event.bIsError = true;
				Event.RawJson = JsonLine;
				FOnClaudeStreamEvent EventDelegate = CurrentConfig.OnStreamEvent;
				AsyncTask(ENamedThreads::GameThread, [EventDelegate, Event]()
				{
					EventDelegate.ExecuteIfBound(Event);
				});
			}

			// Do not parse content blocks from a refused message
			return;
		}

		const TArray<TSharedPtr<FJsonValue>>* ContentArray;
		if (!(*MessageObj)->TryGetArrayField(TEXT("content"), ContentArray))
		{
			UE_LOG(LogUnrealClaude, Warning, TEXT("NDJSON: assistant message.content missing"));
			return;
		}

		for (const TSharedPtr<FJsonValue>& ContentValue : *ContentArray)
		{
			const TSharedPtr<FJsonObject>* ContentObj;
			if (!ContentValue->TryGetObject(ContentObj))
			{
				continue;
			}

			FString ContentType;
			if (!(*ContentObj)->TryGetStringField(TEXT("type"), ContentType))
			{
				continue;
			}

			if (ContentType == TEXT("text"))
			{
				FString Text;
				if ((*ContentObj)->TryGetStringField(TEXT("text"), Text))
				{
					UE_LOG(LogUnrealClaude, Log, TEXT("NDJSON TextContent: %d chars"), Text.Len());
					AccumulatedResponseText += Text;

					// Fire old progress delegate for backward compat
					if (OnProgressDelegate.IsBound())
					{
						FOnClaudeProgress ProgressCopy = OnProgressDelegate;
						AsyncTask(ENamedThreads::GameThread, [ProgressCopy, Text]()
						{
							ProgressCopy.ExecuteIfBound(Text);
						});
					}

					// Fire new structured event
					if (CurrentConfig.OnStreamEvent.IsBound())
					{
						FClaudeStreamEvent Event;
						Event.Type = EClaudeStreamEventType::TextContent;
						Event.Text = Text;
						FOnClaudeStreamEvent EventDelegate = CurrentConfig.OnStreamEvent;
						AsyncTask(ENamedThreads::GameThread, [EventDelegate, Event]()
						{
							EventDelegate.ExecuteIfBound(Event);
						});
					}
				}
			}
			else if (ContentType == TEXT("tool_use"))
			{
				FString ToolName, ToolId;
				(*ContentObj)->TryGetStringField(TEXT("name"), ToolName);
				(*ContentObj)->TryGetStringField(TEXT("id"), ToolId);

				// Serialize input to string
				FString ToolInputStr;
				const TSharedPtr<FJsonObject>* InputObj;
				if ((*ContentObj)->TryGetObjectField(TEXT("input"), InputObj))
				{
					TSharedRef<TJsonWriter<TCHAR, TCondensedJsonPrintPolicy<TCHAR>>> Writer =
						TJsonWriterFactory<TCHAR, TCondensedJsonPrintPolicy<TCHAR>>::Create(&ToolInputStr);
					FJsonSerializer::Serialize((*InputObj).ToSharedRef(), Writer);
					Writer->Close();
				}

				UE_LOG(LogUnrealClaude, Log, TEXT("NDJSON ToolUse: name=%s, id=%s, input=%d chars"),
					*ToolName, *ToolId, ToolInputStr.Len());

				if (CurrentConfig.OnStreamEvent.IsBound())
				{
					FClaudeStreamEvent Event;
					Event.Type = EClaudeStreamEventType::ToolUse;
					Event.ToolName = ToolName;
					Event.ToolCallId = ToolId;
					Event.ToolInput = ToolInputStr;
					Event.RawJson = JsonLine;
					FOnClaudeStreamEvent EventDelegate = CurrentConfig.OnStreamEvent;
					AsyncTask(ENamedThreads::GameThread, [EventDelegate, Event]()
					{
						EventDelegate.ExecuteIfBound(Event);
					});
				}
			}
			else
			{
				UE_LOG(LogUnrealClaude, Verbose, TEXT("NDJSON: unknown content block type: %s"), *ContentType);
			}
		}
	}
	else if (Type == TEXT("user"))
	{
		// Tool result message
		const TSharedPtr<FJsonObject>* MessageObj;
		if (!JsonObj->TryGetObjectField(TEXT("message"), MessageObj))
		{
			return;
		}

		const TArray<TSharedPtr<FJsonValue>>* ContentArray;
		if (!(*MessageObj)->TryGetArrayField(TEXT("content"), ContentArray))
		{
			return;
		}

		for (const TSharedPtr<FJsonValue>& ContentValue : *ContentArray)
		{
			const TSharedPtr<FJsonObject>* ContentObj;
			if (!ContentValue->TryGetObject(ContentObj))
			{
				continue;
			}

			FString ContentType;
			if (!(*ContentObj)->TryGetStringField(TEXT("type"), ContentType))
			{
				continue;
			}

			if (ContentType == TEXT("tool_result"))
			{
				FString ToolUseId, ResultContent;
				(*ContentObj)->TryGetStringField(TEXT("tool_use_id"), ToolUseId);

				// content can be a string OR an array of content blocks
				if (!(*ContentObj)->TryGetStringField(TEXT("content"), ResultContent))
				{
					// Extract text from content block array: [{"type":"text","text":"..."},...]
					const TArray<TSharedPtr<FJsonValue>>* ResultArray;
					if ((*ContentObj)->TryGetArrayField(TEXT("content"), ResultArray))
					{
						for (const TSharedPtr<FJsonValue>& Block : *ResultArray)
						{
							const TSharedPtr<FJsonObject>* BlockObj;
							if (Block->TryGetObject(BlockObj))
							{
								FString BlockType;
								(*BlockObj)->TryGetStringField(TEXT("type"), BlockType);
								if (BlockType == TEXT("text"))
								{
									FString BlockText;
									if ((*BlockObj)->TryGetStringField(TEXT("text"), BlockText))
									{
										if (!ResultContent.IsEmpty())
										{
											ResultContent += TEXT("\n");
										}
										ResultContent += BlockText;
									}
								}
							}
						}
					}
				}

				UE_LOG(LogUnrealClaude, Log, TEXT("NDJSON ToolResult: tool_use_id=%s, content=%d chars"),
					*ToolUseId, ResultContent.Len());

				if (CurrentConfig.OnStreamEvent.IsBound())
				{
					FClaudeStreamEvent Event;
					Event.Type = EClaudeStreamEventType::ToolResult;
					Event.ToolCallId = ToolUseId;
					Event.ToolResultContent = ResultContent;
					Event.RawJson = JsonLine;
					FOnClaudeStreamEvent EventDelegate = CurrentConfig.OnStreamEvent;
					AsyncTask(ENamedThreads::GameThread, [EventDelegate, Event]()
					{
						EventDelegate.ExecuteIfBound(Event);
					});
				}
			}
		}
	}
	else if (Type == TEXT("result"))
	{
		// Final result message with stats
		FString ResultText, Subtype;
		JsonObj->TryGetStringField(TEXT("result"), ResultText);
		JsonObj->TryGetStringField(TEXT("subtype"), Subtype);
		bool bIsError = false;
		JsonObj->TryGetBoolField(TEXT("is_error"), bIsError);
		double DurationMs = 0.0;
		JsonObj->TryGetNumberField(TEXT("duration_ms"), DurationMs);
		double NumTurns = 0.0;
		JsonObj->TryGetNumberField(TEXT("num_turns"), NumTurns);
		double TotalCostUsd = 0.0;
		JsonObj->TryGetNumberField(TEXT("total_cost_usd"), TotalCostUsd);

		// Check for stop_reason in the result event
		FString StopReason;
		JsonObj->TryGetStringField(TEXT("stop_reason"), StopReason);

		UE_LOG(LogUnrealClaude, Log, TEXT("NDJSON Result: subtype=%s, is_error=%d, stop_reason=%s, duration=%.0fms, turns=%.0f, cost=$%.4f, result=%d chars"),
			*Subtype, bIsError, *StopReason, DurationMs, NumTurns, TotalCostUsd, ResultText.Len());

		// If the result carries a refusal stop_reason, emit a Refusal event
		// only if one wasn't already emitted from the assistant message
		if (StopReason == TEXT("refusal"))
		{
			if (!bRefusalDetected.Load())
			{
				UE_LOG(LogUnrealClaude, Warning, TEXT("NDJSON: Refusal detected in result event (stop_reason=refusal)"));

				bRefusalDetected.Store(true);
				AccumulatedResponseText.Empty();

				if (CurrentConfig.OnStreamEvent.IsBound())
				{
					FClaudeStreamEvent RefusalEvent;
					RefusalEvent.Type = EClaudeStreamEventType::Refusal;
					RefusalEvent.StopReason = StopReason;
					RefusalEvent.bIsError = true;
					RefusalEvent.RawJson = JsonLine;
					FOnClaudeStreamEvent EventDelegate = CurrentConfig.OnStreamEvent;
					AsyncTask(ENamedThreads::GameThread, [EventDelegate, RefusalEvent]()
					{
						EventDelegate.ExecuteIfBound(RefusalEvent);
					});
				}
			}
			else
			{
				UE_LOG(LogUnrealClaude, Log, TEXT("NDJSON: Refusal in result event (already handled from assistant message)"));
			}
		}

		if (CurrentConfig.OnStreamEvent.IsBound())
		{
			FClaudeStreamEvent Event;
			Event.Type = EClaudeStreamEventType::Result;
			Event.ResultText = ResultText;
			Event.StopReason = StopReason;
			Event.bIsError = bIsError;
			Event.DurationMs = static_cast<int32>(DurationMs);
			Event.NumTurns = static_cast<int32>(NumTurns);
			Event.TotalCostUsd = static_cast<float>(TotalCostUsd);
			Event.RawJson = JsonLine;
			FOnClaudeStreamEvent EventDelegate = CurrentConfig.OnStreamEvent;
			AsyncTask(ENamedThreads::GameThread, [EventDelegate, Event]()
			{
				EventDelegate.ExecuteIfBound(Event);
			});
		}
	}
	else
	{
		UE_LOG(LogUnrealClaude, Verbose, TEXT("NDJSON: unhandled message type: %s"), *Type);
	}
}

void FClaudeCodeRunner::Cancel()
{
	StopTaskCounter.Set(1);
	RevokeBridgeSession();
	TerminateChild();
	LastPipeActivityMillis.Store(0);
	bSilenceBannerLatched.Store(false);
	bHangDiagnosticLogged.Store(false);
}

bool FClaudeCodeRunner::Init()
{
	// bIsExecuting is already set by ExecuteAsync (thread-safe)
	bRefusalDetected.Store(false);
	NdjsonLineBuffer.Empty();
	AccumulatedResponseText.Empty();
	return true;
}

uint32 FClaudeCodeRunner::Run()
{
	FString Response;
	const bool Success = ExecuteProcess(Response);
	CleanupHandles();
	ReportCompletion(Response, Success);
	return 0;
}

void FClaudeCodeRunner::Stop()
{
	Cancel();
}

void FClaudeCodeRunner::Exit()
{
	bIsExecuting = false;
}

double FClaudeCodeRunner::GetSilenceSeconds() const
{
	const int64 LastMillis = LastPipeActivityMillis.Load();
	if (LastMillis == 0)
	{
		return 0.0;
	}
	const double NowSec = FPlatformTime::Seconds();
	// LastPipeActivityMillis is stored in FPlatformTime::Seconds() units * 1000.
	return NowSec - (static_cast<double>(LastMillis) / 1000.0);
}

bool FClaudeCodeRunner::IsSilenceWarningActive() const
{
	// Compute from the timestamp directly rather than relying on bSilenceBannerLatched.
	// The latch is only set by MaybeFireSilenceWatchdog, which runs on the worker thread's
	// read loop — but the subprocess can hang BEFORE the read loop starts (e.g. stdin
	// WritePipe blocks when the child isn't reading stdin fast enough). By computing
	// silence here on every game-thread Slate tick we catch those pre-read-loop hangs too.
	// LastPipeActivityMillis is seeded in LaunchProcess, so it's valid from process start.
	if (LastPipeActivityMillis.Load() == 0)
	{
		return false;
	}
	return GetSilenceSeconds() >= SilenceWarningThresholdSeconds;
}

void FClaudeCodeRunner::RecordPipeActivity()
{
	const int64 NowMillis = static_cast<int64>(FPlatformTime::Seconds() * 1000.0);
	LastPipeActivityMillis.Store(NowMillis);
	bSilenceBannerLatched.Store(false);
}

FString FClaudeCodeRunner::BuildHangDiagnostic(
	double SilenceSeconds,
	bool bProcRunning,
	const FString& StdinPayload,
	const FString& NdjsonLineBufferSnapshot,
	int32 TaskQueuePending,
	int32 TaskQueueRunning,
	int32 TaskQueueCompleted)
{
	return FString::Printf(
		TEXT("[SilenceWatchdog] silence_sec=%d proc_running=%s payload_chars=%d buffer_chars=%d mcp_queue=%d/%d/%d"),
		FMath::FloorToInt(SilenceSeconds), bProcRunning ? TEXT("true") : TEXT("false"),
		StdinPayload.Len(), NdjsonLineBufferSnapshot.Len(), TaskQueuePending, TaskQueueRunning, TaskQueueCompleted);
}

bool FClaudeCodeRunner::MaybeFireSilenceWatchdog(double NowPlatformSeconds)
{
	const int64 LastMillis = LastPipeActivityMillis.Load();
	if (LastMillis == 0)
	{
		// No subprocess activity recorded yet — nothing to evaluate
		return false;
	}
	const double SilenceSec = NowPlatformSeconds - (static_cast<double>(LastMillis) / 1000.0);

	if (SilenceSec < SilenceWarningThresholdSeconds)
	{
		return false;
	}

	// Banner latch: set unconditionally when over threshold. RecordPipeActivity clears it.
	bSilenceBannerLatched.Store(true);

	// Diagnostic latch: one-shot per session.
	bool bExpected = false;
	const bool bWonTheRace = bHangDiagnosticLogged.CompareExchange(bExpected, true);
	if (!bWonTheRace)
	{
		// Diagnostic already logged this session
		return false;
	}

	// We won the race — emit the real diagnostic.
	int32 Pending = 0, Running = 0, Completed = 0;
	if (FUnrealClaudeModule::IsAvailable())
	{
		TSharedPtr<FUnrealClaudeMCPServer> Server = FUnrealClaudeModule::Get().GetMCPServer();
		if (Server.IsValid())
		{
			TSharedPtr<FMCPToolRegistry> Registry = Server->GetToolRegistry();
			if (Registry.IsValid())
			{
				if (TSharedPtr<FMCPTaskQueue> Queue = Registry->GetTaskQueue())
				{
					Queue->GetStats(Pending, Running, Completed);
				}
			}
		}
	}

	const FString Diag = BuildHangDiagnostic(
		SilenceSec,
		IsChildRunning(),
		FString(),
		NdjsonLineBuffer,
		Pending, Running, Completed);
	UE_LOG(LogUnrealClaude, Warning, TEXT("%s sent_payload_chars=%d"), *Diag, LastStdinPayloadLength);
	return true;
}

bool FClaudeCodeRunner::CreateProcessPipes()
{
	// Create stdout pipe (we read from ReadPipe, child writes to WritePipe)
	if (!FPlatformProcess::CreatePipe(ReadPipe, WritePipe, false))
	{
		UE_LOG(LogUnrealClaude, Error, TEXT("Failed to create stdout pipe"));
		return false;
	}

	// Create stdin pipe (child reads from StdInReadPipe, we write to StdInWritePipe)
	if (!FPlatformProcess::CreatePipe(StdInReadPipe, StdInWritePipe, true))
	{
		UE_LOG(LogUnrealClaude, Error, TEXT("Failed to create stdin pipe"));
		FPlatformProcess::ClosePipe(ReadPipe, WritePipe);
		ReadPipe = nullptr;
		WritePipe = nullptr;
		return false;
	}

	return true;
}

bool FClaudeCodeRunner::LaunchProcess(const FString& WorkingDir)
{
	if (!Bootstrap || StopTaskCounter.GetValue()) return false;
	// Re-read pins immediately before launch. No path discovery, shell, global env mutation or fallback.
	FUnrealClaudeSecureBootstrap Fresh;
	if (!FUnrealClaudeSecureBootstrap::Load(WorkingDir, Fresh, ExecutionError)) return false;
	*Bootstrap = MoveTemp(Fresh);
	uint32 ProcessId = 0;
	{
		FScopeLock Guard(&ProcessLock);
		ProcessHandle = FPlatformProcess::CreateProc(*Bootstrap->GuardExecutable, *Bootstrap->Arguments(),
			false, false, true, &ProcessId, 0, *WorkingDir, WritePipe, StdInReadPipe);
		if (!ProcessHandle.IsValid()) return false;
	}
	{
		FScopeLock Guard(&SessionLock);
		if (StopTaskCounter.GetValue() || !BridgeSession.IsValid() || !BridgeSession->BindProcess(ProcessId))
		{
			if (BridgeSession.IsValid()) BridgeSession->Revoke();
			TerminateChild();
			return false;
		}
	}
	bSilenceBannerLatched.Store(false);
	bHangDiagnosticLogged.Store(false);
	ProcessStartedAt = FPlatformTime::Seconds();
	LastPipeActivityMillis.Store(static_cast<int64>(ProcessStartedAt * 1000.0));
	LastStdinPayloadLength = 0;
	return true;
}

bool FClaudeCodeRunner::WritePrivateInput(const FString& Text)
{
	if (!StdInWritePipe || StopTaskCounter.GetValue() || !IsChildRunning()) return false;
	FTCHARToUTF8 Bytes(*Text);
	int32 Offset = 0;
	while (Offset < Bytes.Length())
	{
		if (StopTaskCounter.GetValue() || !IsChildRunning()) return false;
		const int32 Count = FMath::Min(16384, Bytes.Length() - Offset);
		int32 Written = 0;
		if (!FPlatformProcess::WritePipe(StdInWritePipe, reinterpret_cast<const uint8*>(Bytes.Get()) + Offset, Count, &Written) || Written < 1) return false;
		Offset += Written;
	}
	return true;
}

bool FClaudeCodeRunner::AwaitLaunchAdmission()
{
	FString Response;
	const double Deadline = FPlatformTime::Seconds() + 30.0;
	while (!StopTaskCounter.GetValue() && IsChildRunning() && FPlatformTime::Seconds() < Deadline)
	{
		Response += FPlatformProcess::ReadPipe(ReadPipe);
		if (Response.Len() > 65536) break;
		int32 Newline = INDEX_NONE;
		if (Response.FindChar(TEXT('\n'), Newline))
		{
			// Only the independently installed launcher can emit this before loading client code.
			TSharedPtr<FJsonObject> Json;
			if (!FJsonSerializer::Deserialize(TJsonReaderFactory<>::Create(Response.Left(Newline)), Json) || !Json.IsValid() || Json->Values.Num() != 2) break;
			FString Type, Session;
			if (!Json->TryGetStringField(TEXT("type"), Type) || Type != TEXT("unrealclaude_ready") ||
				!Json->TryGetStringField(TEXT("sessionId"), Session) || Session != LaunchSessionId) break;
			PendingProcessOutput = Response.Mid(Newline + 1);
			return true;
		}
		FPlatformProcess::Sleep(0.01f);
	}
	ExecutionError = TEXT("The owned launcher did not admit the signed release and confined client.");
	return false;
}

FString FClaudeCodeRunner::ReadProcessOutput()
{
	FString FullOutput;

	// Reset NDJSON state for this request
	NdjsonLineBuffer.Empty();
	AccumulatedResponseText.Empty();

	while (!StopTaskCounter.GetValue())
	{
		if (CurrentConfig.TimeoutSeconds > 0 && FPlatformTime::Seconds() - ProcessStartedAt >= CurrentConfig.TimeoutSeconds)
		{
			ExecutionError = TEXT("Claude request timed out.");
			Cancel();
			break;
		}
		FString OutputChunk = MoveTemp(PendingProcessOutput);
		PendingProcessOutput.Empty();
		OutputChunk += FPlatformProcess::ReadPipe(ReadPipe);
		if (FullOutput.Len() + OutputChunk.Len() > 64 * 1024 * 1024 || NdjsonLineBuffer.Len() + OutputChunk.Len() > 8 * 1024 * 1024)
		{
			ExecutionError = TEXT("Claude output exceeded the bounded response size.");
			Cancel();
			break;
		}

		if (!OutputChunk.IsEmpty())
		{
			RecordPipeActivity();
			FullOutput += OutputChunk;

			// NDJSON is line-delimited: buffer chunks until a newline, then split
			NdjsonLineBuffer += OutputChunk;

			int32 NewlineIdx;
			while (NdjsonLineBuffer.FindChar(TEXT('\n'), NewlineIdx))
			{
				FString CompleteLine = NdjsonLineBuffer.Left(NewlineIdx);
				CompleteLine.TrimEndInline();
				NdjsonLineBuffer.RightChopInline(NewlineIdx + 1);

				if (!CompleteLine.IsEmpty())
				{
					ParseAndEmitNdjsonLine(CompleteLine);
				}
			}
		}
		else
		{
			MaybeFireSilenceWatchdog(FPlatformTime::Seconds());
		}

		if (!IsChildRunning())
		{
			RevokeBridgeSession();
			// Drain any output the child wrote between our last read and its exit
			FString RemainingOutput = FPlatformProcess::ReadPipe(ReadPipe);
			while (!RemainingOutput.IsEmpty())
			{
				RecordPipeActivity();
				if (FullOutput.Len() + RemainingOutput.Len() > 64 * 1024 * 1024) { ExecutionError = TEXT("Claude output exceeded the bounded response size."); break; }
				FullOutput += RemainingOutput;
				NdjsonLineBuffer += RemainingOutput;
				RemainingOutput = FPlatformProcess::ReadPipe(ReadPipe);
			}

			int32 FinalNewlineIdx;
			while (NdjsonLineBuffer.FindChar(TEXT('\n'), FinalNewlineIdx))
			{
				FString CompleteLine = NdjsonLineBuffer.Left(FinalNewlineIdx);
				CompleteLine.TrimEndInline();
				NdjsonLineBuffer.RightChopInline(FinalNewlineIdx + 1);

				if (!CompleteLine.IsEmpty())
				{
					ParseAndEmitNdjsonLine(CompleteLine);
				}
			}

			// Parse any final incomplete line (no trailing newline)
			NdjsonLineBuffer.TrimEndInline();
			if (!NdjsonLineBuffer.IsEmpty())
			{
				ParseAndEmitNdjsonLine(NdjsonLineBuffer);
				NdjsonLineBuffer.Empty();
			}

			// Clean-exit-no-output: subprocess finished without producing any NDJSON.
			// This is the "silent crash" path — emit a diagnostic so the user knows why.
			if (FullOutput.IsEmpty() && !bHangDiagnosticLogged.Load())
			{
				// Force-set LastPipeActivityMillis to a value old enough to cross the threshold
				// so MaybeFireSilenceWatchdog emits the diagnostic with current elapsed time.
				const double FakeSilenceSec = SilenceWarningThresholdSeconds + 1.0;
				LastPipeActivityMillis.Store(static_cast<int64>((FPlatformTime::Seconds() - FakeSilenceSec) * 1000.0));
				MaybeFireSilenceWatchdog(FPlatformTime::Seconds());
			}

			break;
		}

		// Brief sleep to avoid busy-waiting the read loop
		FPlatformProcess::Sleep(0.01f);
	}

	return FullOutput;
}

void FClaudeCodeRunner::ReportError(const FString& ErrorMessage)
{
	FOnClaudeResponse CompleteCopy = OnCompleteDelegate;
	FString Message = ErrorMessage;
	AsyncTask(ENamedThreads::GameThread, [CompleteCopy, Message]()
	{
		CompleteCopy.ExecuteIfBound(Message, false);
	});
}

void FClaudeCodeRunner::ReportCompletion(const FString& Output, bool bSuccess)
{
	FOnClaudeResponse CompleteCopy = OnCompleteDelegate;
	FString FinalOutput = Output;
	AsyncTask(ENamedThreads::GameThread, [CompleteCopy, FinalOutput, bSuccess]()
	{
		CompleteCopy.ExecuteIfBound(FinalOutput, bSuccess);
	});
}

bool FClaudeCodeRunner::ExecuteProcess(FString& OutResponse)
{
	ExecutionError.Empty();
	if (!Bootstrap || !CreateProcessPipes() || !LaunchProcess(CurrentConfig.WorkingDirectory))
	{
		RevokeBridgeSession();
		OutResponse = ExecutionError.IsEmpty() ? TEXT("Could not start the owned UnrealClaude launcher.") : ExecutionError;
		return false;
	}
	TSharedPtr<FJsonObject> Bridge;
	if (!FJsonSerializer::Deserialize(TJsonReaderFactory<>::Create(BridgeCapabilityJson), Bridge) || !Bridge.IsValid())
	{
		Cancel();
		OutResponse = TEXT("Could not encode bridge authority.");
		return false;
	}
	TSharedPtr<FJsonObject> Cli = MakeShared<FJsonObject>();
	TArray<FString> Tools = CurrentConfig.AllowedTools;
	Tools.AddUnique(TEXT("mcp__unrealclaude__*"));
	TArray<TSharedPtr<FJsonValue>> Allowed;
	for (const FString& Tool : Tools) Allowed.Add(MakeShared<FJsonValueString>(Tool));
	Cli->SetArrayField(TEXT("allowedTools"), Allowed);
	Cli->SetBoolField(TEXT("skipPermissions"), CurrentConfig.bSkipPermissions);
	TSharedPtr<FJsonObject> Frame = MakeShared<FJsonObject>();
	Frame->SetStringField(TEXT("schema"), TEXT("ki.unrealclaude.launch.v1"));
	Frame->SetStringField(TEXT("projectDirectory"), CurrentConfig.WorkingDirectory);
	Frame->SetStringField(TEXT("pluginDirectory"), GetPluginDirectory());
	Frame->SetObjectField(TEXT("bridge"), Bridge);
	Frame->SetObjectField(TEXT("cli"), Cli);
	FString BootstrapLine;
	const auto Writer = TJsonWriterFactory<TCHAR, TCondensedJsonPrintPolicy<TCHAR>>::Create(&BootstrapLine);
	FJsonSerializer::Serialize(Frame.ToSharedRef(), Writer);
	BootstrapLine += TEXT("\n");
	const bool Sent = BootstrapLine.Len() <= 65536 && WritePrivateInput(BootstrapLine);
	FMemory::Memzero(BootstrapLine.GetCharArray().GetData(), BootstrapLine.Len() * sizeof(TCHAR));
	BootstrapLine.Empty();
	FMemory::Memzero(BridgeCapabilityJson.GetCharArray().GetData(), BridgeCapabilityJson.Len() * sizeof(TCHAR));
	BridgeCapabilityJson.Empty();
	Frame.Reset();
	Bridge.Reset();
	if (!Sent || !AwaitLaunchAdmission())
	{
		Cancel();
		OutResponse = ExecutionError.IsEmpty() ? TEXT("Owned launcher admission failed.") : ExecutionError;
		return false;
	}
	// Preserve the existing prompt bytes and stream-json semantics, entirely in anonymous IPC.
	FString TextPrompt;
	if (!CurrentConfig.SystemPrompt.IsEmpty()) TextPrompt = FString::Printf(TEXT("[CONTEXT]\n%s\n[/CONTEXT]\n\n"), *CurrentConfig.SystemPrompt);
	TextPrompt += CurrentConfig.Prompt;
	FString Payload = BuildStreamJsonPayload(TextPrompt, CurrentConfig.AttachedImagePaths);
	LastStdinPayloadLength = Payload.Len();
	if (!WritePrivateInput(Payload))
	{
		Cancel();
		OutResponse = TEXT("The client input pipe closed before the request was delivered.");
		return false;
	}
	Payload.Empty();
	TextPrompt.Empty();
	FPlatformProcess::ClosePipe(StdInReadPipe, StdInWritePipe);
	StdInReadPipe = nullptr;
	StdInWritePipe = nullptr;
	const FString FullOutput = ReadProcessOutput();
	RevokeBridgeSession();
	OutResponse = AccumulatedResponseText;
	if (OutResponse.IsEmpty() && !FullOutput.IsEmpty()) OutResponse = ParseStreamJsonOutput(FullOutput);
	int32 ExitCode = -1;
	bool HasExit = false;
	{
		FScopeLock Guard(&ProcessLock);
		if (ProcessHandle.IsValid()) HasExit = FPlatformProcess::GetProcReturnCode(ProcessHandle, &ExitCode);
	}
	if (!ExecutionError.IsEmpty()) OutResponse = ExecutionError;
	return HasExit && ExitCode == 0 && ExecutionError.IsEmpty() && !StopTaskCounter.GetValue() && !bRefusalDetected.Load();
}

// FClaudeCodeSubsystem is now in ClaudeSubsystem.cpp
