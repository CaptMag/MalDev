#include "NtdllUnhooking.h"

#define NTDLL_PATH L"C:\\Windows\\System32\\Ntdll.dll"

// References:
// https://github.com/SaadAhla/ntdlll-unhooking-collection
// https://github.com/tlsbollei/HookDetector
// Maldev Academy

int main(void)
{

	if (!OpenAndWriteUnhookedNtdll(NTDLL_PATH))
	{
		PRINT_ERROR("OpenAndWriteUnhookedNtdll");
		return 1;
	}

	OKAY("Done!");

	CHAR("Quit...");
	getchar();

	return 0;

}