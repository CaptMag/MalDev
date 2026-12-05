#include "Syscalls.h"

uint32_t
HashAnsiStringCrc32
(
	_In_ LPCSTR aString
)
{

	uint32_t	crc = 0xFFFFFFFF;
	size_t		i	= 0;

	while (aString[i] != '\0')
	{

		uint8_t byte = aString[i];
		crc = crc ^ byte;

		for (uint8_t j = 8; j > 0; --j)
		{

			crc = (crc >> 1) ^ ((crc & 1) ? 0xEDB88320u : 0u);

		}
		i++;

	}

	return crc ^ 0xFFFFFFFF;

}

uint32_t
HashWideStringCrc32
(
	_In_ LPCWSTR wString
)
{

	uint32_t	crc = 0xFFFFFFFF;
	size_t		i	= 0;

	while (wString[i] != '\0')
	{

		uint8_t byte = wString[i];
		crc = crc ^ byte;

		for (uint8_t j = 8; j > 0; --j)
		{

			crc = (crc >> 1) ^ ((crc & 1) ? 0xEDB88320u : 0u);

		}
		i++;

	}

	return crc ^ 0xFFFFFFFF;

}

HMODULE
GetModuleHandleH
(
	_In_ uint32_t DllModuleHash
)
{

	PPEB					pPeb				= (PPEB)__readgsqword(0x60);
	PPEB_LDR_DATA			pLdr				= (PPEB_LDR_DATA)pPeb->Ldr;
	PLIST_ENTRY				Head				= &pLdr->InLoadOrderModuleList;
	PLIST_ENTRY				pList				= Head->Flink;
	PLDR_DATA_TABLE_ENTRY	pDataLdr			= NULL;

	HMODULE					ModuleBaseAddress	= NULL;

	for (pList; pList != Head; pList = pList->Flink)
	{

		pDataLdr = (PLDR_DATA_TABLE_ENTRY)pList;

		if (HashWideStringCrc32(pDataLdr->BaseDllName.Buffer) == DllModuleHash)
		{
			ModuleBaseAddress = (HMODULE)pDataLdr->DllBase;
			break;
		}

	}

	return ModuleBaseAddress;

}

PVOID
ResolveHashedAddress
(
	_In_		PVOID		ModuleBaseAddress,
	_In_		uint32_t	FunctionHash
)
{

	PIMAGE_NT_HEADERS64		pImageNtHeader			= NULL;
	PIMAGE_EXPORT_DIRECTORY pImageExportDirectory	= NULL;
	PDWORD					AddressOfFunctions		= NULL;
	PDWORD					AddressOfNames			= NULL;
	PWORD					AddressOfNamesOrdinals	= NULL;

	PCHAR					FunctionName			= NULL;
	PVOID					FunctionAddress			= NULL;
	PCHAR					FunctionMod				= NULL;
	CHAR					ForwarderName[MAX_PATH] = { 0 };
	DWORD					DotOffset				= 0;
	DWORD					OrdinalIndex			= 0;

	pImageNtHeader			= (PIMAGE_NT_HEADERS64)(U_PTR(ModuleBaseAddress) + ((PIMAGE_DOS_HEADER)ModuleBaseAddress)->e_lfanew);
	pImageExportDirectory	= (PIMAGE_EXPORT_DIRECTORY)(U_PTR(ModuleBaseAddress) + pImageNtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);

	AddressOfNames			= (PDWORD)(U_PTR(ModuleBaseAddress) + pImageExportDirectory->AddressOfNames);
	AddressOfFunctions		= (PDWORD)(U_PTR(ModuleBaseAddress) + pImageExportDirectory->AddressOfFunctions);
	AddressOfNamesOrdinals	= (PWORD)(U_PTR(ModuleBaseAddress) + pImageExportDirectory->AddressOfNameOrdinals);

	for (DWORD i = 0; i < pImageExportDirectory->NumberOfNames; i++)
	{

		FunctionName = (PCHAR)(U_PTR(ModuleBaseAddress) + AddressOfNames[i]);

		if (HashAnsiStringCrc32(FunctionName) == FunctionHash)
		{

			FunctionAddress = C_PTR(U_PTR(ModuleBaseAddress) + AddressOfFunctions[AddressOfNamesOrdinals[i]]);
			return ((FunctionAddress != NULL)) ? FunctionAddress : NULL;

		}

	}

	return NULL;

}

INT
WINAPI
SyscallMemCmp // basically just memcmp, but checks if the original 4 bytes of the ntapi is hooked
(
	_In_ PVOID NtFunctionAddress
)
{

	PBYTE VirtualAddress = (PBYTE)NtFunctionAddress;

	if (VirtualAddress[0] == 0x4C && VirtualAddress[1] == 0x8B && VirtualAddress[2] == 0xD1 && VirtualAddress[3] == 0xB8)
		return 0x00;

	return 1;

}

BOOLEAN
ResolveIndirectSyscall
(
	_In_	uint64_t	FunctionHash,
	_Out_	Syscaller*	SyscallGate
)
{

	if ((SyscallGate->NtExportAddress = ResolveHashedAddress(GetModuleHandleH(ntdll_dll_HASH), FunctionHash)) == NULL)
		return FALSE;

	BOOLEAN FoundSSNOpcode		= FALSE;

	PBYTE	NextSyscallStubDown = 0;
	PBYTE	NextSyscallStubUp	= 0;


	// non-hooked syscall stub
	if (SyscallMemCmp(SyscallGate->NtExportAddress) == 0x00)
	{

		SyscallGate->SSN = *((PWORD)((PBYTE)SyscallGate->NtExportAddress + 4));

		FoundSSNOpcode = TRUE;

	}
	else // hooked syscall stub
	{

		for (DWORD i = 1; i < SEARCH_RANGE; i++)
		{

			NextSyscallStubDown = (PBYTE)SyscallGate->NtExportAddress + i * DOWN;
			NextSyscallStubUp	= (PBYTE)SyscallGate->NtExportAddress + i * UP;

			if (SyscallMemCmp(NextSyscallStubDown) == 0x00)
			{

				SyscallGate->SSN = (*((PWORD)(NextSyscallStubDown + 4)) - i);

				FoundSSNOpcode = TRUE;
				break;

			}
			else if (SyscallMemCmp(NextSyscallStubUp) == 0x00)
			{

				SyscallGate->SSN = (*((PWORD)(NextSyscallStubUp + 4)) + i);

				FoundSSNOpcode = TRUE;
				break;

			}

		}

	}

	if (!FoundSSNOpcode)
		return FALSE;

	for (DWORD x = 0; x < SEARCH_RANGE; x++)
	{

		if (*((PBYTE)SyscallGate->NtExportAddress + x) == 0x0F && *((PBYTE)SyscallGate->NtExportAddress + x + 1) == 0x05)
		{

			SyscallGate->SyscallGate = C_PTR((INT_PTR)SyscallGate->NtExportAddress + x);
			break;

		}

	}

	return ((SyscallGate->SyscallGate != NULL && FoundSSNOpcode)) ? TRUE : FALSE;

}