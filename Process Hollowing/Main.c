#include "ProcessHollowing.h"

int main()
{

	LPVOID TargetPayloadBuffer = NULL;

	if (!ReadTargetFileW(L"C:\\Windows\\System32\\calc.exe", &TargetPayloadBuffer))
	{
		PRINT_ERROR("ReadTargetFileW");
		return 1;
	}

	if (!PerformHollowExecution(TargetPayloadBuffer))
	{
		PRINT_ERROR("PerformHollowExecution");
		return 1;
	}

	CHAR("Quit...");
	getchar();

	return 0;

}