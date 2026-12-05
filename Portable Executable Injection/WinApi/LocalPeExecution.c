#include "LocalPeExecution.h"

BOOL ReadTargetFileW
(
	_In_ LPCWSTR TargetFile,
	_Out_ LPVOID* FileBuffer
)
{

	BOOL	State				= TRUE;

	HANDLE	FileHandle			= NULL;
	DWORD	NumberOfBytesRead	= 0;

	if ((FileHandle = CreateFileW(TargetFile, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)) == INVALID_HANDLE_VALUE) {
		PRINT_ERROR("CreateFileA");
		State = FALSE; goto _END_FUNC;
	}

	if (!(NumberOfBytesRead = GetFileSize(FileHandle, NULL)) == INVALID_FILE_SIZE) {
		PRINT_ERROR("GetFileSize");
		State = FALSE; goto _END_FUNC;
	}

	if ((*FileBuffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, NumberOfBytesRead)) == NULL) {
		PRINT_ERROR("HeapAlloc");
		State = FALSE; goto _END_FUNC;
	}

	if (!ReadFile(FileHandle, *FileBuffer, NumberOfBytesRead, &NumberOfBytesRead, NULL)) {
		PRINT_ERROR("ReadFile");
		State = FALSE; goto _END_FUNC;
	}

_END_FUNC:

	if (FileHandle != NULL && FileHandle != INVALID_HANDLE_VALUE)
		CloseHandle(FileHandle);

	return State;

}

BOOL ResolveIAT
(
	_In_ PVOID ImageBase,
	_In_ PIMAGE_DATA_DIRECTORY IatRva
)
{

	PIMAGE_THUNK_DATA			pOriginalThunkData			= NULL;
	PIMAGE_THUNK_DATA			pFirstThunkData				= NULL;

	PIMAGE_IMPORT_DESCRIPTOR	pImageImportDescriptor		= NULL;
	PIMAGE_IMPORT_BY_NAME		pImageImportByName			= NULL;

	PCHAR						ImportModuleName			= NULL;
	HMODULE						ImportModule				= NULL;

	PVOID						Function					= NULL;
	LPVOID						ImportAddressTableDirectory = NULL;


	ImportAddressTableDirectory = C_PTR(U_PTR(ImageBase) + IatRva->VirtualAddress);

	for (pImageImportDescriptor = ImportAddressTableDirectory; pImageImportDescriptor->Name != 0; ++pImageImportDescriptor)
	{

		pOriginalThunkData	= C_PTR(U_PTR(ImageBase) + pImageImportDescriptor->OriginalFirstThunk);
		pFirstThunkData		= C_PTR(U_PTR(ImageBase) + pImageImportDescriptor->FirstThunk);
		ImportModuleName	= C_PTR(U_PTR(ImageBase) + pImageImportDescriptor->Name);

		if ((ImportModule = LoadLibraryA(ImportModuleName)) == NULL)
			return FALSE;

		for (; pOriginalThunkData->u1.AddressOfData != 0; ++pOriginalThunkData, ++pFirstThunkData)
		{

			if (pOriginalThunkData->u1.Function == 0 && pFirstThunkData->u1.Function == 0)
				break;

			if (IMAGE_SNAP_BY_ORDINAL(pOriginalThunkData->u1.Ordinal))
			{

				if ((Function = GetProcAddress(ImportModule, (LPCSTR)IMAGE_ORDINAL(pOriginalThunkData->u1.Ordinal))) == NULL)
					return FALSE;

				pFirstThunkData->u1.Function = (ULONGLONG)Function;

			}
			else
			{

				pImageImportByName = C_PTR(U_PTR(ImageBase) + pOriginalThunkData->u1.AddressOfData);
				if ((Function = GetProcAddress(ImportModule, pImageImportByName->Name)) == NULL)
					return FALSE;

				pFirstThunkData->u1.Function = (ULONGLONG)Function;

			}

		}

	}

	return TRUE;

}

BOOLEAN 
ProcessSectionRelocations
(
	_In_	DWORD		RVA,
	_In_	PVOID		ImageBase,
	_In_	DWORD_PTR	Delta
)
{

	PIMAGE_BASE_RELOCATION	Reloc = NULL;
	PBASE_RELOCATION_ENTRY	RelocEntry = NULL;
	DWORD					Size = 0;

	Reloc = (PIMAGE_BASE_RELOCATION)((PBYTE)ImageBase + RVA);

	while (Reloc->VirtualAddress != 0)
	{

		Size = (Reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
		RelocEntry = (PBASE_RELOCATION_ENTRY)(Reloc + 1);

		for (DWORD i = 0; i < Size; i++)
		{

			switch (RelocEntry[i].Type)
			{
			case IMAGE_REL_BASED_DIR64:
			{
				ULONGLONG* PatchedAddress = (ULONGLONG*)((PBYTE)ImageBase + Reloc->VirtualAddress + RelocEntry[i].Offset);
				*PatchedAddress += (ULONGLONG)Delta;
				break;
			}
			case IMAGE_REL_BASED_HIGHLOW:
			{
				DWORD* PatchedAddress = (DWORD*)((PBYTE)ImageBase + Reloc->VirtualAddress + RelocEntry[i].Offset);
				*PatchedAddress += (DWORD)Delta;
				break;
			}
			case IMAGE_REL_BASED_HIGH:
			{
				WORD* PatchedAddress = (WORD*)((PBYTE)ImageBase + Reloc->VirtualAddress + RelocEntry[i].Offset);
				*PatchedAddress += HIWORD(Delta);
				break;
			}
			case IMAGE_REL_BASED_LOW:
			{
				WORD* PatchedAddress = (WORD*)((PBYTE)ImageBase + Reloc->VirtualAddress + RelocEntry[i].Offset);
				*PatchedAddress += LOWORD(Delta);
				break;
			}
			case IMAGE_REL_BASED_ABSOLUTE:
				continue;
			}

		}
		Reloc = (PIMAGE_BASE_RELOCATION)((PBYTE)Reloc + Reloc->SizeOfBlock);

	}

	return ((Reloc != NULL)) ? TRUE : FALSE;

}

BOOL ChangeMemoryProtection
(
	_In_ PVOID TargetBaseAddress,
	_In_ PIMAGE_NT_HEADERS pImgNt
)
{


	PIMAGE_SECTION_HEADER pImgSec = IMAGE_FIRST_SECTION(pImgNt);

	for (int i = 0; i < pImgNt->FileHeader.NumberOfSections; i++)
	{

		ULONG ulProtection = 0;
		ULONG ulOldProt = 0;

		if (pImgSec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)
			ulProtection = PAGE_EXECUTE;

		if (pImgSec[i].Characteristics & IMAGE_SCN_MEM_READ)
			ulProtection = PAGE_READONLY;

		if (pImgSec[i].Characteristics & IMAGE_SCN_MEM_WRITE)
			ulProtection = PAGE_WRITECOPY;

		if ((pImgSec[i].Characteristics & IMAGE_SCN_MEM_READ) && (pImgSec[i].Characteristics & IMAGE_SCN_MEM_WRITE))
			ulProtection = PAGE_READWRITE;

		if ((pImgSec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) && (pImgSec[i].Characteristics & IMAGE_SCN_MEM_WRITE))
			ulProtection = PAGE_EXECUTE_WRITECOPY;

		if ((pImgSec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) && (pImgSec[i].Characteristics & IMAGE_SCN_MEM_READ))
			ulProtection = PAGE_EXECUTE_READ;

		if ((pImgSec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) && (pImgSec[i].Characteristics & IMAGE_SCN_MEM_WRITE) && (pImgSec[i].Characteristics & IMAGE_SCN_MEM_READ))
			ulProtection = PAGE_EXECUTE_READWRITE;

		PVOID BaseAddress = C_PTR((U_PTR(TargetBaseAddress) + pImgSec[i].VirtualAddress));
		SIZE_T Size = pImgSec[i].SizeOfRawData;

		if (!VirtualProtect(BaseAddress, Size, ulProtection, &ulOldProt))
		{
			return FALSE;
		}

	}

	return TRUE;

}

BOOLEAN PortableExecutableInjection
(
	_In_ LPVOID TargetPayloadBuffer
)
{

	PIMAGE_NT_HEADERS64		pImageNtHeader			= NULL;
	PIMAGE_SECTION_HEADER	pImageSectionHeader		= NULL;
	PIMAGE_DATA_DIRECTORY   pImageEntryBaseReloc	= NULL;

	PVOID					ImageBase				= NULL;
	PVOID					EntryPoint				= NULL;
	MAIN					pMain					= NULL;

	DWORD_PTR				Delta					= 0;
	DWORD					RelocRva				= 0;

	pImageNtHeader					= (PIMAGE_NT_HEADERS64)(U_PTR(TargetPayloadBuffer) + ((PIMAGE_DOS_HEADER)TargetPayloadBuffer)->e_lfanew);
	pImageSectionHeader				= IMAGE_FIRST_SECTION(pImageNtHeader);
	pImageEntryBaseReloc			= &pImageNtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];

	if ((ImageBase = VirtualAlloc(NULL, pImageNtHeader->OptionalHeader.SizeOfImage, (MEM_COMMIT | MEM_RESERVE), PAGE_READWRITE)) == NULL)
	{
		PRINT_ERROR("VirtualAlloc");
		return FALSE;
	}

	INFO("[0x%p] Base Address", ImageBase);

	for (DWORD i = 0; i < pImageNtHeader->FileHeader.NumberOfSections; i++)
	{

		if (pImageSectionHeader[i].SizeOfRawData == 0)
			continue;

		memcpy
		(
			C_PTR((U_PTR(ImageBase) + pImageSectionHeader[i].VirtualAddress)),
			C_PTR((U_PTR(TargetPayloadBuffer) + pImageSectionHeader[i].PointerToRawData)),
			pImageSectionHeader[i].SizeOfRawData
		);

	}

	Delta		= (U_PTR(ImageBase) - pImageNtHeader->OptionalHeader.ImageBase);
	RelocRva	= pImageEntryBaseReloc->VirtualAddress;

	if (!ResolveIAT(ImageBase, pImageEntryBaseReloc))
	{
		PRINT_ERROR("ResolveIAT");
		return FALSE;
	}

	INFO("Import Address/Lookup Table Resolved Successfully!");

	if (!ProcessSectionRelocations(RelocRva, ImageBase, Delta))
	{
		PRINT_ERROR("RelocSections");
		return FALSE;
	}

	INFO("Address Relocations Successfull!");

	if (!ChangeMemoryProtection(ImageBase, pImageNtHeader))
	{
		PRINT_ERROR("ChangeMemoryProtection");
		return FALSE;
	}

	INFO("Memory Protections Changed!");

	EntryPoint = C_PTR((U_PTR(ImageBase) + pImageNtHeader->OptionalHeader.AddressOfEntryPoint));
	if (!EntryPoint)
		return FALSE;

	INFO("[0x%p] Entry Point", EntryPoint);

	pMain = (MAIN)EntryPoint;
	return pMain();

}