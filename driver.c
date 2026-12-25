#include "definitions.h"

VOID DriverUnload(PDRIVER_OBJECT drvObj)
{
    UNREFERENCED_PARAMETER(drvObj);

    UninitCr3Guard();
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drvObj, PUNICODE_STRING regPath)
{
	UNREFERENCED_PARAMETER(drvObj);
	UNREFERENCED_PARAMETER(regPath);
    
	drvObj->DriverUnload = DriverUnload;
    
	DbgPrintEx(0, 0, "[cr3Guard]: Driver entry.\n");
    
	return InitCr3Guard();
}