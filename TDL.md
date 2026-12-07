# TDL (Turla Driver Loader)
## Driver loader for bypassing Windows x64 Driver Signature Enforcement

For more info see 
+ Defeating x64 Driver Signature Enforcement http://www.kernelmode.info/forum/viewtopic.php?f=11&t=3322 (unavailable), see WebArchive https://web.archive.org/web/20191118022329/http://www.kernelmode.info/forum/viewtopic.php?f=11&t=3322

+ WinNT/Turla http://www.kernelmode.info/forum/viewtopic.php?f=16&t=3193 (unavailable), see WebArchive https://web.archive.org/web/20190331020642/http://www.kernelmode.info/forum/viewtopic.php?f=16&t=3193

# System Requirements and limitations

+ x64 Windows 7/8/8.1/10/11.
+ TDL is designed only for x64 Windows; Vista is not listed as supported because it is obsolete.
+ Administrative privileges are required.
+ Loaded drivers MUST BE specially designed to run as "driverless."
+ No SEH support for target drivers.
+ No driver unloading.
+ Only ntoskrnl import resolved; everything else is up to you.
+ Dummy driver examples are provided.

Use it at your own risk. Some lazy AVs may flag this loader as malware.

While both DSEFix and TDL take advantage of a driver exploit, they differ completely in how they use it.
+ DSEFix manipulates a kernel variable called g_CiEnabled (Vista/7, ntoskrnl.exe) and/or g_CiOptions (8+, CI.DLL). The main advantage of DSEFix is its simplicity: you turn DSE off, load your driver (or a patched one), and nothing else is required. The main disadvantage of DSEFix is that on modern versions of Windows (8+), the g_CiOptions variable is subject to PatchGuard (KPP) protection, which means DSEFix is a potential BSOD generator.
+ TDL does not patch any kernel variables, which makes it PatchGuard-friendly. It uses small shellcode that maps your driver to kernel mode without involving the Windows loader (and as a result, without triggering any parts of DSE) and executes it. This is the main advantage of TDL: a non-invasive bypass of DSE. There are many disadvantages, however - the first and main one being that your driver MUST be specially created to run as "driverless," which means you will be unable to load any driver, only specially designed ones. Your driver will exist in kernel mode as an executable code buffer, it won't be linked to PsLoadedModuleList, and there will be other limitations. However, this code will run in kernel mode, and user-mode applications will be able to communicate with it. You can load multiple drivers, provided they do not conflict with each other.

# How it work

It uses the WinNT/Turla VirtualBox kernel-mode exploit technique to write code to kernel memory and then execute it. TDL uses custom bootstrap shellcode to map your specially designed driver and call its entry point (DriverEntry). Note that the DriverEntry parameters will be invalid and must not be used. Examples of specially designed drivers are available as DummyDrv and DummyDrv2. Your DriverEntry will run at IRQL PASSIVE_LEVEL.

# Build 

TDL comes with full source code.
In order to build from source you need Microsoft Visual Studio 2026 and later versions. For driver builds you need Microsoft Windows Driver Kit 8.1 and/or above.

# Deprecation

This repository is an archive for historical purposes.

# Authors

(c) 2016 - 2026 TDL Project

# Credits

+ R136a1
+ N. Rin
+ MP_ART
