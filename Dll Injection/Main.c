#include "DllInjector.h"

int main()
{

	LPCWSTR DllPath					= L".\\Dll\\Dll.dll";

	WCHAR	FullDllPath[MAX_PATH]	= { 0 };

	DWORD	FileBufferSize			= 0;

	if (GetFullPathNameW(DllPath, MAX_PATH, FullDllPath, NULL) == 0)
	{
		PRINT_ERROR("GetFullPathNameW");
		return 1;
	}

	FileBufferSize = (wcslen(FullDllPath) + 1) * sizeof(WCHAR);

	if (!DllInjection(FullDllPath, (SIZE_T)FileBufferSize))
	{
		PRINT_ERROR("DllInjection");
		return 1;
	}

	CHAR("Quit...");
	getchar();

	return 0;

}