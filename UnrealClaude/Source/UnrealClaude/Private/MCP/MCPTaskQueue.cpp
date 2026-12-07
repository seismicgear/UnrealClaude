// Copyright Natali Caggiano. All Rights Reserved.

#include "MCPTaskQueue.h"
#include "MCPToolRegistry.h"
#include "UnrealClaudeModule.h"
#include "Async/Async.h"
#include "Containers/Ticker.h"

FMCPTaskQueue::FMCPTaskQueue(FMCPToolRegistry* InToolRegistry)
	: ToolRegistry(InToolRegistry)
	, Lifetime(MakeShared<FMCPTaskQueueLifetime, ESPMode::ThreadSafe>())
	, WorkerThread(nullptr)
	, bShouldStop(false)
	, WakeUpEvent(nullptr)
	, LastCleanupTime(FDateTime::UtcNow())
{
	WakeUpEvent = FPlatformProcess::GetSynchEventFromPool();
	if (!WakeUpEvent)
	{
		UE_LOG(LogUnrealClaude, Error, TEXT("Failed to get sync event from pool for task queue"));
	}
}

FMCPTaskQueue::~FMCPTaskQueue()
{
	Shutdown();
	if (WakeUpEvent)
	{
		FPlatformProcess::ReturnSynchEventToPool(WakeUpEvent);
		WakeUpEvent = nullptr;
	}
}

void FMCPTaskQueue::Start()
{
	if (WorkerThread)
	{
		return; // Already running
	}

	bShouldStop = false;
	// A restarted queue must never reactivate callbacks retained from an older run.
	Lifetime = MakeShared<FMCPTaskQueueLifetime, ESPMode::ThreadSafe>();
	Lifetime->Stopped.Store(false);

	WorkerThread = FRunnableThread::Create(
		this,
		TEXT("MCPTaskQueue"),
		0,  // Default stack size
		TPri_BelowNormal
	);

	if (WorkerThread)
	{
		UE_LOG(LogUnrealClaude, Log, TEXT("MCP Task Queue started"));
	}
	else
	{
		Lifetime->Stopped.Store(true);
		UE_LOG(LogUnrealClaude, Error, TEXT("Failed to create MCP Task Queue thread"));
	}
}

void FMCPTaskQueue::Stop()
{
	// Called by FRunnableThread when Kill() is invoked
	bShouldStop = true;
	Lifetime->Stopped.Store(true);

	if (WakeUpEvent)
	{
		WakeUpEvent->Trigger();
	}
}

void FMCPTaskQueue::Shutdown()
{
	Lifetime->Stopped.Store(true);
	{
		FScopeLock Lock(&TasksLock);
		for (const auto& Pair : Tasks)
		{
			Pair.Value->bCancellationRequested = true;
			if (Pair.Value->Invocation.IsValid()) Pair.Value->Invocation->Cancel();
			if (Pair.Value->Status.Load() == EMCPTaskStatus::Pending)
			{
				Pair.Value->Result = FMCPToolResult::Error(TEXT("Task cancelled by editor Stop"));
				Pair.Value->CompletedTime = FDateTime::UtcNow();
				Pair.Value->Status.Store(EMCPTaskStatus::Cancelled);
			}
		}
	}
	FRunnableThread* ThreadToKill = WorkerThread;
	if (!ThreadToKill)
	{
		FScopeLock Lock(&Lifetime->DispatchLock);
		for (const auto& Dispatch : Lifetime->Dispatches) FTSTicker::GetCoreTicker().RemoveTicker(Dispatch.Handle);
		Lifetime->Dispatches.Empty();
		return;
	}

	// Clear the pointer first to prevent re-entry
	WorkerThread = nullptr;

	UE_LOG(LogUnrealClaude, Log, TEXT("MCP Task Queue shutting down..."));

	// Set stop flag explicitly (in case Kill doesn't call Stop properly)
	bShouldStop = true;

	if (WakeUpEvent)
	{
		WakeUpEvent->Trigger();
	}

	// Kill() calls our Stop() then waits for Run() to return
	ThreadToKill->Kill(true);

	delete ThreadToKill;
	{
		FScopeLock Lock(&Lifetime->DispatchLock);
		for (const auto& Dispatch : Lifetime->Dispatches) FTSTicker::GetCoreTicker().RemoveTicker(Dispatch.Handle);
		Lifetime->Dispatches.Empty();
	}

	UE_LOG(LogUnrealClaude, Log, TEXT("MCP Task Queue stopped"));
}

FGuid FMCPTaskQueue::SubmitTask(const FString& ToolName, TSharedPtr<FJsonObject> Parameters, uint32 TimeoutMs)
{
	if (Lifetime->Stopped.Load() || !FMCPInvocationScope::Allows(ToolName)) return FGuid();
	if (ToolRegistry && !ToolRegistry->HasTool(ToolName))
	{
		UE_LOG(LogUnrealClaude, Warning, TEXT("Cannot submit task: Tool '%s' not found"), *ToolName);
		return FGuid();
	}

	TSharedPtr<FMCPAsyncTask> Task = MakeShared<FMCPAsyncTask>();
	Task->ToolName = ToolName;
	Task->Parameters = Parameters;
	Task->TimeoutMs = TimeoutMs > 0 ? TimeoutMs : Config.DefaultTimeoutMs;
	Task->Invocation = FMCPInvocationScope::ForTool(ToolName, Task->TimeoutMs, nullptr, true);
	if (!Task->Invocation.IsValid()) return FGuid();

	{
		FScopeLock Lock(&TasksLock);

		int32 ActiveTasks = 0;
		for (const auto& Pair : Tasks)
		{
			if (!Pair.Value->IsComplete())
			{
				ActiveTasks++;
			}
		}

		if (ActiveTasks >= Config.MaxHistorySize)
		{
			UE_LOG(LogUnrealClaude, Warning, TEXT("Task queue at capacity (%d tasks), rejecting new task"), Config.MaxHistorySize);
			return FGuid();
		}

		Tasks.Add(Task->TaskId, Task);
		PendingQueue.Enqueue(Task->TaskId);
	}

	UE_LOG(LogUnrealClaude, Log, TEXT("Task submitted: %s (tool: %s)"), *Task->TaskId.ToString(), *ToolName);

	if (WakeUpEvent)
	{
		WakeUpEvent->Trigger();
	}

	return Task->TaskId;
}

TSharedPtr<FMCPAsyncTask> FMCPTaskQueue::GetTask(const FGuid& TaskId) const
{
	FScopeLock Lock(&TasksLock);
	const TSharedPtr<FMCPAsyncTask>* Found = Tasks.Find(TaskId);
	const auto Caller = FMCPInvocationScope::Current();
	if (Caller.IsValid() && Found && !Caller->CanAccess((*Found)->Invocation)) return nullptr;
	return Found ? *Found : nullptr;
}

bool FMCPTaskQueue::GetTaskResult(const FGuid& TaskId, FMCPToolResult& OutResult) const
{
	TSharedPtr<FMCPAsyncTask> Task = GetTask(TaskId);
	if (!Task.IsValid() || !Task->IsComplete())
	{
		return false;
	}

	OutResult = Task->Result;
	return true;
}

bool FMCPTaskQueue::CancelTask(const FGuid& TaskId)
{
	TSharedPtr<FMCPAsyncTask> Task = GetTask(TaskId);
	if (!Task.IsValid())
	{
		return false;
	}

	EMCPTaskStatus CurrentStatus = Task->Status.Load();
	if (Task->Invocation.IsValid()) Task->Invocation->Cancel();
	if (CurrentStatus == EMCPTaskStatus::Pending)
	{
		Task->Status.Store(EMCPTaskStatus::Cancelled);
		Task->CompletedTime = FDateTime::UtcNow();
		Task->Result = FMCPToolResult::Error(TEXT("Task cancelled before execution"));
		UE_LOG(LogUnrealClaude, Log, TEXT("Task cancelled (pending): %s"), *TaskId.ToString());
		return true;
	}
	else if (CurrentStatus == EMCPTaskStatus::Running)
	{
		// Running tasks can only be flagged — actual cancellation is cooperative
		Task->bCancellationRequested = true;
		UE_LOG(LogUnrealClaude, Log, TEXT("Task cancellation requested (running): %s"), *TaskId.ToString());
		return true;
	}

	return false; // Already complete
}

TArray<TSharedPtr<FMCPAsyncTask>> FMCPTaskQueue::GetAllTasks(bool bIncludeCompleted) const
{
	TArray<TSharedPtr<FMCPAsyncTask>> Result;

	FScopeLock Lock(&TasksLock);
	for (const auto& Pair : Tasks)
	{
		const auto Caller = FMCPInvocationScope::Current();
		if (Caller.IsValid() && !Caller->CanAccess(Pair.Value->Invocation)) continue;
		if (bIncludeCompleted || !Pair.Value->IsComplete())
		{
			Result.Add(Pair.Value);
		}
	}

	Result.Sort([](const TSharedPtr<FMCPAsyncTask>& A, const TSharedPtr<FMCPAsyncTask>& B)
	{
		return A->SubmittedTime > B->SubmittedTime;
	});

	return Result;
}

void FMCPTaskQueue::GetStats(int32& OutPending, int32& OutRunning, int32& OutCompleted) const
{
	OutPending = 0;
	OutRunning = 0;
	OutCompleted = 0;

	FScopeLock Lock(&TasksLock);
	for (const auto& Pair : Tasks)
	{
		const auto Caller = FMCPInvocationScope::Current();
		if (Caller.IsValid() && !Caller->CanAccess(Pair.Value->Invocation)) continue;
		switch (Pair.Value->Status.Load())
		{
		case EMCPTaskStatus::Pending:
			OutPending++;
			break;
		case EMCPTaskStatus::Running:
			OutRunning++;
			break;
		default:
			OutCompleted++;
			break;
		}
	}
}

bool FMCPTaskQueue::Init()
{
	return true;
}

uint32 FMCPTaskQueue::Run()
{
	while (!bShouldStop)
	{
		FGuid TaskId;
		bool bHasTask = false;

		{
			FScopeLock Lock(&TasksLock);
			if (Lifetime->RunningTaskCount.Load() < Config.MaxConcurrentTasks)
			{
				while (PendingQueue.Dequeue(TaskId))
				{
					TSharedPtr<FMCPAsyncTask>* Found = Tasks.Find(TaskId);
					if (Found && (*Found)->Status.Load() == EMCPTaskStatus::Pending)
					{
						bHasTask = true;
						break;
					}
				}
			}
		}

		if (bHasTask)
		{
			TSharedPtr<FMCPAsyncTask> Task = GetTask(TaskId);
			if (Task.IsValid())
			{
				Lifetime->RunningTaskCount++;
				ExecuteTask(Task);
			}
		}

		FDateTime Now = FDateTime::UtcNow();
		CheckTimeouts();
		if ((Now - LastCleanupTime).GetTotalSeconds() >= Config.CleanupIntervalSeconds)
		{
			CleanupOldTasks();
			LastCleanupTime = Now;
		}

		// Sleep to avoid consuming 100% CPU and allow responsive shutdown
		FPlatformProcess::Sleep(0.01f);
	}

	return 0;
}

void FMCPTaskQueue::Exit()
{
	FScopeLock Lock(&TasksLock);
	for (auto& Pair : Tasks)
	{
		if (!Pair.Value->IsComplete())
		{
			Pair.Value->bCancellationRequested = true;
			if (Pair.Value->Invocation.IsValid()) Pair.Value->Invocation->Cancel();
		}
	}
}

void FMCPTaskQueue::ExecuteTask(TSharedPtr<FMCPAsyncTask> Task)
{
	const auto State = Lifetime;
	const auto Tool = ToolRegistry ? ToolRegistry->FindSharedTool(Task->ToolName) : nullptr;
	const auto Finished = MakeShared<TAtomic<bool>, ESPMode::ThreadSafe>(false);
	// The closure owns its tool, task and cancellation state. It never retains a
	// raw registry or queue pointer that could outlive editor shutdown.
	const auto Handle = FTSTicker::GetCoreTicker().AddTicker(TEXT("MCPTask_Execute"), 0.0f,
		[Task, Tool, State, Finished](float) -> bool
	{
		if (State->Stopped.Load() || Task->bCancellationRequested || !Tool.IsValid() ||
			!Task->Invocation.IsValid() || !Task->Invocation->CanContinue())
		{
			Task->Status.Store(EMCPTaskStatus::Cancelled);
			Task->Result = FMCPToolResult::Error(TEXT("Task authority ended before execution"));
			Task->CompletedTime = FDateTime::UtcNow();
			State->RunningTaskCount--;
			Finished->Store(true);
			return false;
		}
		Task->Status.Store(EMCPTaskStatus::Running);
		Task->StartedTime = FDateTime::UtcNow();
		FMCPInvocationScope Scope(Task->Invocation);
		FMCPToolResult Result = Tool->Execute(Task->Parameters.IsValid()
			? Task->Parameters.ToSharedRef() : MakeShared<FJsonObject>());
		if (State->Stopped.Load() || Task->bCancellationRequested || !Task->Invocation->CanContinue())
		{
			Task->Status.Store(EMCPTaskStatus::Cancelled);
			Task->Result = FMCPToolResult::Error(TEXT("Task authority ended during execution"));
		}
		else
		{
			Task->Result = MoveTemp(Result);
			Task->Status.Store(Task->Result.bSuccess ? EMCPTaskStatus::Completed : EMCPTaskStatus::Failed);
		}
		Task->CompletedTime = FDateTime::UtcNow();
		Task->Progress.Store(100);
		State->RunningTaskCount--;
		Finished->Store(true);
		return false;
	});
	FScopeLock Lock(&State->DispatchLock);
	if (State->Stopped.Load())
	{
		FTSTicker::GetCoreTicker().RemoveTicker(Handle);
	}
	else
	{
		State->Dispatches.RemoveAll([](const FMCPQueuedDispatch& Dispatch) { return Dispatch.Finished->Load(); });
		State->Dispatches.Add({Handle, Finished});
	}
}

void FMCPTaskQueue::CleanupOldTasks()
{
	FDateTime CutoffTime = FDateTime::UtcNow() - FTimespan::FromSeconds(Config.ResultRetentionSeconds);

	TArray<FGuid> TasksToRemove;

	{
		FScopeLock Lock(&TasksLock);
		for (const auto& Pair : Tasks)
		{
			if (Pair.Value->IsComplete() && Pair.Value->CompletedTime < CutoffTime)
			{
				TasksToRemove.Add(Pair.Key);
			}
		}

		for (const FGuid& Id : TasksToRemove)
		{
			Tasks.Remove(Id);
		}
	}

	if (TasksToRemove.Num() > 0)
	{
		UE_LOG(LogUnrealClaude, Log, TEXT("Cleaned up %d old tasks"), TasksToRemove.Num());
	}
}

void FMCPTaskQueue::CheckTimeouts()
{
	FScopeLock Lock(&TasksLock);
	for (const auto& Pair : Tasks)
	{
		const auto& Task = Pair.Value;
		if (!Task->IsComplete() && (!Task->Invocation.IsValid() || !Task->Invocation->CanContinue()))
		{
			Task->bCancellationRequested = true;
			if (Task->Invocation.IsValid()) Task->Invocation->Cancel();
			if (Task->Status.Load() == EMCPTaskStatus::Pending)
			{
				Task->Result = FMCPToolResult::Error(TEXT("Task authority expired or was revoked before execution"));
				Task->CompletedTime = FDateTime::UtcNow();
				Task->Status.Store(EMCPTaskStatus::Cancelled);
			}
		}
	}
}
