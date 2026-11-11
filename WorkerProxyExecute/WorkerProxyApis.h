#pragma once
#include <Windows.h>
#include <stdio.h>

#define NtCurrentProcess() ((HANDLE)(LONG_PTR)-1)
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#define STATUS_SUCCESS (NTSTATUS)0x00000000L
#define STATUS_UNSUCCESSFUL       ((NTSTATUS)0xC0000001L)
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000DL)
#define OKAY(MSG, ...) printf("[+] "		  MSG "\n", ##__VA_ARGS__)
#define INFO(MSG, ...) printf("[*] "          MSG "\n", ##__VA_ARGS__)
#define WARN(MSG, ...) fprintf(stderr, "[-] " MSG "\n", ##__VA_ARGS__)
#define CHAR(MSG, ...) printf("[>] Press <Enter> to "		MSG "\n", ##__VA_ARGS__)
#define PRINT_ERROR(MSG, ...) fprintf(stderr, "[!] " MSG " Failed! Error: 0x%lx""\n", GetLastError())
#define NT_ERROR(MSG, ...) fprintf(stderr, "[!] " MSG " Failed! Error: 0x%08X""\n", Status)

typedef enum _SECTION_INHERIT
{
	ViewShare = 1, // The mapped view of the section will be mapped into any child processes created by the process.
	ViewUnmap = 2  // The mapped view of the section will not be mapped into any child processes created by the process.
} SECTION_INHERIT;

typedef enum _EVENT_TYPE
{
	NotificationEvent,
	SynchronizationEvent
} EVENT_TYPE;

typedef _Function_class_(RTL_WORK_CALLBACK)
VOID NTAPI RTL_WORK_CALLBACK(
	_In_ PVOID ThreadParameter
);

typedef RTL_WORK_CALLBACK* PRTL_WORK_CALLBACK;

typedef struct _UNICODE_STRING
{
	USHORT Length;
	USHORT MaximumLength;
	_Field_size_bytes_part_opt_(MaximumLength, Length) PWCH Buffer;
} UNICODE_STRING, * PUNICODE_STRING;

typedef struct _OBJECT_ATTRIBUTES
{
	ULONG Length;
	HANDLE RootDirectory;
	PUNICODE_STRING ObjectName;
	ULONG Attributes;
	PSECURITY_DESCRIPTOR SecurityDescriptor;
	PSECURITY_QUALITY_OF_SERVICE SecurityQualityOfService;
} OBJECT_ATTRIBUTES, * POBJECT_ATTRIBUTES;

typedef struct
{

	PVOID			NtCreateSectionAddress;

	PHANDLE			SectionHandle;
	PLARGE_INTEGER	MaximumSize;
	ULONG			SectionPageProtection;
	ULONG			AllocationAttributes;

} CREATE_SEC_PROXY;

typedef struct
{

	PVOID				NtMapViewOfSectionAddress;

	HANDLE				SectionHandle;
	HANDLE				ProcessHandle;
	PVOID				BaseAddress;
	PSIZE_T				ViewSize;
	SECTION_INHERIT		InheritDiposition;
	ULONG				PageProtection;

} MAP_SEC_PROXY;

typedef struct
{

	PVOID			NtCreateThreadExAddress;

	HANDLE			ThreadHandle;
	HANDLE			ProcessHandle;
	PVOID			StartRoutine;

} CREATE_THREAD_PROXY;

extern VOID ProxyNtCreateSection(_In_ CREATE_SEC_PROXY* NtCreateSectionCtx);
extern VOID ProxyNtMapViewOfSection(_In_ MAP_SEC_PROXY* NtMapViewOfSectionCtx);
extern VOID ProxyNtCreateThreadEx(_In_ CREATE_THREAD_PROXY* NtCreateThreadExCtx);

typedef NTSTATUS (NTAPI* fnRtlQueueWorkItem)(
	_In_ PRTL_WORK_CALLBACK Function,
	_In_opt_ PVOID Context,
	_In_ ULONG Flags
);

typedef NTSTATUS (NTAPI* fnNtCreateEvent)(
	_Out_ PHANDLE EventHandle,
	_In_ ACCESS_MASK DesiredAccess,
	_In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
	_In_ EVENT_TYPE EventType,
	_In_ BOOLEAN InitialState
);

BOOLEAN
LocalMappingInjection
(
	_In_ PVOID	Payload,
	_In_ SIZE_T PayloadSize
);