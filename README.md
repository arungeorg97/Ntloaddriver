# NtLoadDriver

A Windows kernel driver loader that uses undocumented Native API functions (`NtLoadDriver` / `NtUnloadDriver`) from `ntdll.dll` directly, bypassing the Windows Service Control Manager (SCM).

## How It Works

The program follows these steps when loading a driver:

1. **Resolve ntdll functions at runtime** — `NtLoadDriver`, `NtUnloadDriver`, and `RtlAdjustPrivilege` are found via `GetProcAddress` instead of static linking, avoiding import library dependencies.
2. **Enable `SeLoadDriverPrivilege`** — Calls `RtlAdjustPrivilege` to enable the privilege on the current token. This privilege is present on all administrator tokens but must be explicitly enabled.
3. **Create a service registry key** — Writes the required values under `HKLM\SYSTEM\CurrentControlSet\Services\<servicename>`:

   | Value | Type | Data |
   |---|---|---|
   | `ImagePath` | `REG_EXPAND_SZ` | `\??\<full_path_to_driver.sys>` |
   | `Type` | `REG_DWORD` | `1` (SERVICE_KERNEL_DRIVER) |
   | `Start` | `REG_DWORD` | `3` (SERVICE_DEMAND_START) |
   | `ErrorControl` | `REG_DWORD` | `1` (SERVICE_ERROR_NORMAL) |

4. **Call `NtLoadDriver`** — Passes the registry key path as a `UNICODE_STRING`. On failure, the registry key is automatically deleted to avoid orphaned entries.

When unloading (`-u` flag), `NtUnloadDriver` is called first, then the registry key is deleted.

## Usage

> Must be run as **Administrator**.

```
NtLoaddriver.exe <path\to\driver.sys>
NtLoaddriver.exe <path\to\driver.sys> -u
```

| Argument | Description |
|---|---|
| `<path\to\driver.sys>` | Path to the kernel driver (relative or absolute) |
| `-u` | Unload the driver and remove its registry key |

### Example

```cmd
# Load a driver
NtLoaddriver.exe C:\drivers\mydriver.sys

# Unload a driver and clean up
NtLoaddriver.exe C:\drivers\mydriver.sys -u
```

## Requirements

- Windows 10 or later
- Administrator privileges
- A valid kernel driver (`.sys` file)
- Driver must be properly signed (or test signing / KMCS settings must allow unsigned drivers)

## Building

Open `NtLoaddriver.sln` in **Visual Studio 2022** and build. Both `x86` and `x64` targets are supported in `Debug` and `Release` configurations.

Toolchain: MSVC v143 (`platform toolset v143`), Windows SDK 10.0.

## Error Codes

Common `NTSTATUS` values returned by `NtLoadDriver`:

| NTSTATUS | Meaning |
|---|---|
| `0xC0000034` | Object name not found — check `ImagePath` in the registry |
| `0xC0000428` | Invalid image hash — driver is not properly signed |
| `0xC000009A` | Insufficient resources |
| `0xC0000022` | Access denied — not running as Administrator |
| `0xC0000263` | Driver `DriverEntry` returned an error |
| `0xC000010E` | Driver is already loaded |


```

## Notes

- The `ImagePath` uses the NT namespace prefix `\??\` (e.g., `\??\C:\drivers\mydriver.sys`), which is the format `NtLoadDriver` expects.
- If `NtLoadDriver` fails, the registry key created in step 3 is automatically removed, keeping the system clean.
- The program reports whether `SeLoadDriverPrivilege` was already enabled or had to be enabled, which is useful for diagnosing privilege issues.
