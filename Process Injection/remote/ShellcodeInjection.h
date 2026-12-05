#pragma once
#include <Windows.h>
#include <stdio.h>
#include <TlHelp32.h>

#define NtCurrentProcess() ((HANDLE)(LONG_PTR)-1)
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#define STATUS_SUCCESS (NTSTATUS)0x00000000L
#define OKAY(MSG, ...) printf("[+] "		  MSG "\n", ##__VA_ARGS__)
#define INFO(MSG, ...) printf("[*] "          MSG "\n", ##__VA_ARGS__)
#define WARN(MSG, ...) fprintf(stderr, "[-] " MSG "\n", ##__VA_ARGS__)
#define CHAR(MSG, ...) printf("[>] Press <Enter> to "		MSG "\n", ##__VA_ARGS__)
#define PRINT_ERROR(MSG, ...) fprintf(stderr, "[!] " MSG " Failed! Error: 0x%lx""\n", GetLastError())
#define NTERROR(MSG, ...) fprintf(stderr, "[!] " MSG " Failed! Error: 0x%08X""\n", status)

/**
* @brief
*	Inject Target Process w/ MSFVenom Calc Shellcode
* 
* @param ProcessHandle:
*	Target's Process Handle
* 
* @param ThreadHandle:
*	Target's Thread Handle
* 
* @param Payload:
*	User-Defined Payload (Shellcode)
* 
* @param PayloadSize:
*	Size Of Payload
* 
* @param ProcessId:
*	Target Process's uniquely identifiable Process ID
* 
* @param ThreadId:
*	Target Process's uniquely identifiable Thread ID
* 
* @return BOOL:
*	TRUE on Sucess, FALSE on Failure
*/
BOOLEAN 
ShellcodeInjection
(
	_In_ PVOID Payload,
	_In_ SIZE_T PayloadSize
);