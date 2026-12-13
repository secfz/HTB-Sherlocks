# Hack The Box Sherlock: FortySeven-2

## Overview

FortySeven-2 is a Very Easy malware-analysis Sherlock focused on an AsyncShell sample associated with Mysterious Elephant, also tracked as APT-K-47. The objective is to inspect a .NET executable, recover its metadata, identify its network configuration, and understand how it executes commands.

All analysis below was performed statically. The executable was not run.

## Evidence and safe handling

The downloaded archive contains two encrypted ZIP layers:

- Outer archive: `FortySeven-2.zip`
- Inner archive: `DANGER.zip`
- Extracted executable: `5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4`

The archive passwords are provided by the Sherlock:

- Outer ZIP password: `hacktheblue`
- Inner ZIP password: `dYzFM3K0tyg&`

The inner archive contains a PE executable. It should only be handled in an isolated analysis VM or Pwnbox. Do not execute it on a normal workstation.

## Extraction commands

Create an analysis directory and extract the outer archive:

```bash
mkdir -p /tmp/fortyseven
unzip -P 'hacktheblue' -o FortySeven-2.zip -d /tmp/fortyseven
```

Inspect the extracted files:

```bash
find /tmp/fortyseven -maxdepth 2 -type f -printf '%p %s bytes\\n'
```

Extract the inner archive:

```bash
mkdir -p /tmp/fortyseven/sample
unzip -P 'dYzFM3K0tyg&' -o /tmp/fortyseven/DANGER.zip \\
  -d /tmp/fortyseven/sample
```

Identify the file type:

```bash
file /tmp/fortyseven/sample/*
```

Result:

```text
PE32 executable for MS Windows 6.00 (GUI), Intel i386 Mono/.Net assembly, 3 sections
```

## PE metadata

`exiftool` reveals the embedded PE metadata:

```bash
exiftool /tmp/fortyseven/sample/5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4
```

Important fields include:

```text
Original File Name : 04122023.exe
Internal Name      : 04122023.exe
Product Name       : 04122023
File Description    : 04122023
Target Framework    : .NET Framework 4.7.2
```

The PE header timestamp is malformed and resolves to a future date. Using `pefile` confirms the raw timestamp and UTC conversion:

```bash
python3 - <<'PY'
import datetime
import pefile

path = '/tmp/fortyseven/sample/5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4'
pe = pefile.PE(path)
timestamp = pe.FILE_HEADER.TimeDateStamp
print(hex(timestamp))
print(datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc))
PY
```

Output:

```text
0xd71c6dcd
2084-05-12 10:09:17+00:00
```

## Static strings and configuration

Extract ASCII and UTF-16 strings:

```bash
strings -a /tmp/fortyseven/sample/*
strings -el /tmp/fortyseven/sample/*
```

The wide-character strings expose the network configuration and command-handling logic:

```text
185.243.113.187
ServerIP
Port
exit
powershell
cmd
```

The hardcoded C2 address is therefore `185.243.113.187`.

## .NET intermediate-language analysis

The executable can be disassembled with Mono's `monodis` utility:

```bash
monodis /tmp/fortyseven/sample/5488dbae6130ffd0a0840a1cce2b5add22967697c23c924150966eaecebea3c4 \\
  > /tmp/fortyseven/fortyseven.il
```

Search for the configuration fields and process-execution logic:

```bash
rg -n -C 6 'ServerIP|Port|powershell|StartsWith|ProcessStartInfo|exit' \\
  /tmp/fortyseven/fortyseven.il
```

The IL contains:

```text
.field private static literal string ServerIP = "185.243.113.187"
.field private static literal int32 Port = int32(0x000001bb)
```

`0x1bb` converts to decimal port `443`.

The normal command interpreter is configured as follows:

```text
FileName = "cmd"
Arguments = "/c " + command
```

Before starting the process, the program checks whether the received command begins with `powershell`. If it does, the executable changes the process filename to `powershell`:

```text
command.ToLower().StartsWith("powershell")
```

The program also writes `exit` to the child process's standard input, which cleanly terminates the command session.

## PE Studio observation

PE Studio identifies two suspicious process-related imports/indicators. The longer name is:

```text
UseShellExecute
```

This corresponds to the .NET `ProcessStartInfo` configuration used when creating the child process.

## Task answers

| Task | Answer |
|---:|---|
| 1 | `04122023.exe` |
| 2 | `2084-05-12 10:09:17` |
| 3 | `AsyncShell` |
| 4 | `.NET` |
| 5 | `UseShellExecute` |
| 6 | `185.243.113.187` |
| 7 | `443` |
| 8 | `exit` |
| 9 | `powershell` |

## Malware behavior summary

The sample is a small asynchronous .NET TCP command shell. It connects to the hardcoded server `185.243.113.187` over TCP port `443`, sends identification information, receives commands, and normally executes them through `cmd.exe /c`. Commands beginning with `powershell` are instead passed to PowerShell. Command output is collected and returned to the C2 server. The session can be terminated with the `exit` keyword.

The unusual future PE timestamp is an artifact of the executable's header and should not be interpreted as a genuine creation date.

## References

- Knownsec 404 Team, *Unveiling the Past and Present of APT-K-47 Weapon: Asyncshell*.
- Knownsec 404 Team, *APT-K-47 “Mysterious Elephant”, a new APT organization in South Asia*.
- Hack The Box Sherlock: FortySeven-2.
