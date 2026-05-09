/*
 * LoadDriver.cpp
 *
 * Loads or unloads a kernel driver using NtLoadDriver / NtUnloadDriver.
 * All three ntdll functions (NtLoadDriver, NtUnloadDriver,
 * RtlAdjustPrivilege) are resolved at runtime via GetProcAddress so no
 * import lib is needed.
 *
 * Usage:
 *   LoadDriver.exe <path\to\driver.sys>        -- load
 *   LoadDriver.exe <path\to\driver.sys> -u     -- unload + registry cleanup
 *
 * Requires:
 *   - Elevated process (Administrator)
 *   - SeLoadDriverPrivilege (present on every admin token, just needs enabling)
 */

#include <Windows.h>
#include <winternl.h>
#include <stdio.h>

#pragma comment(lib, "advapi32.lib")

 // -----------------------------------------------------------------------
 // ntdll prototypes (not exposed in SDK headers)
 // -----------------------------------------------------------------------
typedef NTSTATUS(NTAPI* pfnNtLoadDriver)      (PUNICODE_STRING DriverServiceName);
typedef NTSTATUS(NTAPI* pfnNtUnloadDriver)    (PUNICODE_STRING DriverServiceName);
typedef NTSTATUS(NTAPI* pfnRtlAdjustPrivilege)(ULONG Privilege, BOOLEAN Enable,
    BOOLEAN CurrentThread, PBOOLEAN OldValue);

static pfnNtLoadDriver       _NtLoadDriver = NULL;
static pfnNtUnloadDriver     _NtUnloadDriver = NULL;
static pfnRtlAdjustPrivilege _RtlAdjustPrivilege = NULL;

#define NT_SUCCESS(s)              (((NTSTATUS)(s)) >= 0)
#define SE_LOAD_DRIVER_PRIVILEGE   10UL

// Registry path fragments
#define SVC_KEY_PREFIX   L"SYSTEM\\CurrentControlSet\\Services\\"
#define NT_REG_PREFIX    L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\"

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------
static void InitUnicodeString(UNICODE_STRING* us, const wchar_t* str)
{
    us->Length = (USHORT)(wcslen(str) * sizeof(wchar_t));
    us->MaximumLength = us->Length + (USHORT)sizeof(wchar_t);
    us->Buffer = (PWSTR)str;
}

static void GetServiceName(const wchar_t* driverPath,
    wchar_t* out, size_t outCch)
{
    // Take everything after the last path separator
    const wchar_t* p = wcsrchr(driverPath, L'\\');
    const wchar_t* q = wcsrchr(driverPath, L'/');
    const wchar_t* filename = driverPath;
    if (p && p > filename) filename = p + 1;
    if (q && q > filename) filename = q + 1;

    wcsncpy_s(out, outCch, filename, _TRUNCATE);

    // Strip extension
    wchar_t* dot = wcsrchr(out, L'.');
    if (dot) *dot = L'\0';
}

// -----------------------------------------------------------------------
// Step 1 � resolve ntdll functions
// -----------------------------------------------------------------------
static BOOL ResolveNtdllFunctions(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) { printf("[-] GetModuleHandle(ntdll) failed\n"); return FALSE; }

    _NtLoadDriver = (pfnNtLoadDriver)GetProcAddress(ntdll, "NtLoadDriver");
    _NtUnloadDriver = (pfnNtUnloadDriver)GetProcAddress(ntdll, "NtUnloadDriver");
    _RtlAdjustPrivilege = (pfnRtlAdjustPrivilege)GetProcAddress(ntdll, "RtlAdjustPrivilege");

    if (!_NtLoadDriver || !_NtUnloadDriver || !_RtlAdjustPrivilege) {
        printf("[-] Failed to resolve one or more ntdll exports\n");
        return FALSE;
    }

    printf("[+] Resolved NtLoadDriver       @ 0x%p\n", (void*)_NtLoadDriver);
    printf("[+] Resolved NtUnloadDriver     @ 0x%p\n", (void*)_NtUnloadDriver);
    printf("[+] Resolved RtlAdjustPrivilege @ 0x%p\n", (void*)_RtlAdjustPrivilege);
    return TRUE;
}

// -----------------------------------------------------------------------
// Step 2 � enable SeLoadDriverPrivilege on the current token
// -----------------------------------------------------------------------
static BOOL EnableLoadDriverPrivilege(void)
{
    BOOLEAN oldValue = FALSE;
    NTSTATUS status = _RtlAdjustPrivilege(SE_LOAD_DRIVER_PRIVILEGE,
        TRUE, FALSE, &oldValue);
    if (!NT_SUCCESS(status)) {
        printf("[-] RtlAdjustPrivilege(SeLoadDriverPrivilege) failed: 0x%08X\n",
            (unsigned)status);
        printf("    Make sure the process is running as Administrator.\n");
        return FALSE;
    }
    printf("[+] SeLoadDriverPrivilege enabled (was previously %s)\n",
        oldValue ? "enabled" : "disabled");
    return TRUE;
}

// -----------------------------------------------------------------------
// Step 3 � create the HKLM service registry key NtLoadDriver needs
// -----------------------------------------------------------------------
static BOOL CreateServiceKey(const wchar_t* serviceName,
    const wchar_t* fullDriverPath)
{
    wchar_t keyPath[512];
    swprintf_s(keyPath, _countof(keyPath), L"%s%s", SVC_KEY_PREFIX, serviceName);

    HKEY  hKey = NULL;
    DWORD disposition = 0;
    LONG  result = RegCreateKeyExW(HKEY_LOCAL_MACHINE, keyPath, 0, NULL,
        REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS,
        NULL, &hKey, &disposition);
    if (result != ERROR_SUCCESS) {
        printf("[-] RegCreateKeyExW failed: %ld  (are you running as Administrator?)\n",
            result);
        return FALSE;
    }

    const wchar_t* action = (disposition == REG_CREATED_NEW_KEY)
        ? L"created" : L"opened (already existed)";
    printf("[+] Registry key %ws: HKLM\\%ws\n", action, keyPath);

    // ImagePath must use the NT device path prefix \??\ (NT namespace)
    wchar_t imagePath[MAX_PATH + 8];
    swprintf_s(imagePath, _countof(imagePath), L"\\??\\%s", fullDriverPath);

    DWORD valType = 1;  // SERVICE_KERNEL_DRIVER
    DWORD valStart = 3;  // SERVICE_DEMAND_START
    DWORD valErrCtl = 1;  // SERVICE_ERROR_NORMAL

    // Set all required values
    struct { const wchar_t* name; DWORD type; const BYTE* data; DWORD size; } vals[] = {
        { L"ImagePath",    REG_EXPAND_SZ, (BYTE*)imagePath, (DWORD)((wcslen(imagePath) + 1) * sizeof(wchar_t)) },
        { L"Type",         REG_DWORD,     (BYTE*)&valType,   sizeof(DWORD) },
        { L"Start",        REG_DWORD,     (BYTE*)&valStart,  sizeof(DWORD) },
        { L"ErrorControl", REG_DWORD,     (BYTE*)&valErrCtl, sizeof(DWORD) },
    };

    for (int i = 0; i < 4; i++) {
        result = RegSetValueExW(hKey, vals[i].name, 0,
            vals[i].type, vals[i].data, vals[i].size);
        if (result != ERROR_SUCCESS) {
            printf("[-] RegSetValueEx(%ws) failed: %ld\n", vals[i].name, result);
            RegCloseKey(hKey);
            return FALSE;
        }
    }

    RegCloseKey(hKey);

    printf("    ImagePath     = %ws\n", imagePath);
    printf("    Type          = 1  (SERVICE_KERNEL_DRIVER)\n");
    printf("    Start         = 3  (SERVICE_DEMAND_START)\n");
    printf("    ErrorControl  = 1  (SERVICE_ERROR_NORMAL)\n");
    return TRUE;
}

// -----------------------------------------------------------------------
// Step 4 � call NtLoadDriver
// -----------------------------------------------------------------------
static BOOL LoadDriver(const wchar_t* serviceName)
{
    wchar_t regPath[512];
    swprintf_s(regPath, _countof(regPath), L"%s%s", NT_REG_PREFIX, serviceName);

    UNICODE_STRING us;
    InitUnicodeString(&us, regPath);

    printf("[*] Calling NtLoadDriver(\"%ws\") ...\n", regPath);
    NTSTATUS status = _NtLoadDriver(&us);

    if (NT_SUCCESS(status)) {
        printf("[+] NtLoadDriver returned STATUS_SUCCESS (0x%08X)\n", (unsigned)status);
        return TRUE;
    }

    // 0xC000010E � driver already mapped into kernel space
    if ((unsigned)status == 0xC000010EU) {
        printf("[!] STATUS_IMAGE_ALREADY_LOADED (0xC000010E) � driver is already running\n");
        return TRUE;
    }

    // Common error codes translated for convenience
    const char* hint = "";
    switch ((unsigned)status) {
    case 0xC0000034: hint = " (object name not found � check ImagePath)";      break;
    case 0xC0000428: hint = " (invalid image hash � driver not signed / KMCS)"; break;
    case 0xC000009A: hint = " (insufficient resources)";                         break;
    case 0xC0000022: hint = " (access denied � not running as Administrator)";   break;
    case 0xC0000263: hint = " (driver failed its DriverEntry)";                  break;
    }
    printf("[-] NtLoadDriver failed: 0x%08X%s\n", (unsigned)status, hint);
    return FALSE;
}

// -----------------------------------------------------------------------
// Step 5 (optional) � NtUnloadDriver + registry cleanup
// -----------------------------------------------------------------------
static BOOL UnloadDriver(const wchar_t* serviceName)
{
    wchar_t regPath[512];
    swprintf_s(regPath, _countof(regPath), L"%s%s", NT_REG_PREFIX, serviceName);

    UNICODE_STRING us;
    InitUnicodeString(&us, regPath);

    printf("[*] Calling NtUnloadDriver(\"%ws\") ...\n", regPath);
    NTSTATUS status = _NtUnloadDriver(&us);

    if (NT_SUCCESS(status)) {
        printf("[+] NtUnloadDriver returned STATUS_SUCCESS (0x%08X)\n", (unsigned)status);
        return TRUE;
    }

    printf("[-] NtUnloadDriver failed: 0x%08X\n", (unsigned)status);
    return FALSE;
}

static void DeleteServiceKey(const wchar_t* serviceName)
{
    wchar_t keyPath[512];
    swprintf_s(keyPath, _countof(keyPath), L"%s%s", SVC_KEY_PREFIX, serviceName);

    LONG result = RegDeleteKeyW(HKEY_LOCAL_MACHINE, keyPath);
    if (result == ERROR_SUCCESS)
        printf("[+] Registry key deleted: HKLM\\%ws\n", keyPath);
    else
        printf("[-] RegDeleteKey failed: %ld\n", result);
}

// -----------------------------------------------------------------------
// Entry point
// -----------------------------------------------------------------------
int wmain(int argc, wchar_t* argv[])
{
    printf("=======================================\n");
    printf("  Driver Loader via NtLoadDriver\n");
    printf("=======================================\n\n");

    if (argc < 2) {
        printf("Usage:\n");
        printf("  %ws <driver.sys>        load the driver\n", argv[0]);
        printf("  %ws <driver.sys> -u     unload + clean up registry\n\n", argv[0]);
        return 1;
    }

    const BOOL unload = (argc >= 3 && _wcsicmp(argv[2], L"-u") == 0);

    // --- Resolve ntdll functions ---
    printf("[*] Resolving ntdll functions...\n");
    if (!ResolveNtdllFunctions()) return 1;
    printf("\n");

    // --- Enable privilege ---
    printf("[*] Enabling SeLoadDriverPrivilege...\n");
    if (!EnableLoadDriverPrivilege()) return 1;
    printf("\n");

    // --- Resolve absolute path ---
    wchar_t fullPath[MAX_PATH] = {};
    if (!GetFullPathNameW(argv[1], MAX_PATH, fullPath, NULL)) {
        printf("[-] GetFullPathNameW failed: %lu\n", GetLastError());
        return 1;
    }

    // --- Derive service name from filename without extension ---
    wchar_t serviceName[256] = {};
    GetServiceName(fullPath, serviceName, _countof(serviceName));

    printf("[+] Driver path   : %ws\n", fullPath);
    printf("[+] Service name  : %ws\n\n", serviceName);

    if (!unload) {
        // Verify the file actually exists before touching the registry
        if (GetFileAttributesW(fullPath) == INVALID_FILE_ATTRIBUTES) {
            printf("[-] File not found: %ws\n", fullPath);
            return 1;
        }

        printf("[*] Setting up service registry key...\n");
        if (!CreateServiceKey(serviceName, fullPath)) return 1;
        printf("\n");

        printf("[*] Loading driver...\n");
        if (!LoadDriver(serviceName)) {
            printf("\n[*] Cleaning up registry after failed load...\n");
            DeleteServiceKey(serviceName);
            return 1;
        }

        printf("\n[+] Done. Driver \"%ws\" is loaded.\n", serviceName);
        printf("    To unload: %ws \"%ws\" -u\n", argv[0], argv[1]);
    }
    else {
        printf("[*] Unloading driver...\n");
        UnloadDriver(serviceName);
        printf("\n[*] Cleaning up registry key...\n");
        DeleteServiceKey(serviceName);
        printf("\n[+] Done.\n");
    }

    return 0;
}
