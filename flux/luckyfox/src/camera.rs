//! SC3336 camera on MIPI: V4L2 MMAP streaming on `/dev/video11` (`rkisp_mainpath`), Y plane
//! only.
//!
//! # Why the raw ioctl ABI
//!
//! Same reason as [`crate::panel`]: this carrier takes no third-party crates, so a frame is
//! the kernel's own `linux/videodev2.h` ABI spoken directly — `VIDIOC_QUERYCAP`, `S_FMT`,
//! `REQBUFS`, `QUERYBUF`, `mmap`, `QBUF`, `STREAMON`, `DQBUF` — instead of a `v4l`-crate
//! wrapper. The request numbers are `_IOR`/`_IOW`/`_IOWR` encodings that *carry the size of
//! the struct they point at*, so every struct below is pinned by a `size_of` and an
//! `offset_of` assertion and the request numbers are computed from those sizes rather than
//! written down as magic constants. A struct that drifts by one field changes the ioctl
//! number, which is exactly the failure mode a comment saying "68 bytes" does not catch.
//!
//! # Why this is the **multiplanar** API (`*_MPLANE`)
//!
//! Measured on the board, not chosen: `/dev/video11` is `rkisp_v7` / `rkisp_mainpath`, and
//! `v4l2-ctl -d /dev/video11 --info` reports `Capabilities 0x84201000`,
//! `Device Caps 0x04201000` — `V4L2_CAP_VIDEO_CAPTURE_MPLANE` (0x1000), **not**
//! `V4L2_CAP_VIDEO_CAPTURE` (0x1). Every capture node in the rkisp family is multiplanar-only
//! (`video12`'s selfpath reports the same caps), so there is no single-planar node to fall
//! back to — the first run of this module against the board stopped on exactly that check,
//! which is why the check now names the single-planar case instead of leaving it implicit.
//! A single-planar node is refused by name: implementing both APIs would be two paths where
//! the board offers one.
//!
//! The multiplanar shapes are: `v4l2_format.fmt.pix_mp` for the format, `type = 9` on the
//! buffer ioctls, `buffer.length` = *number of planes*, and `buffer.m.planes` = a pointer to a
//! `struct v4l2_plane` array the caller owns for the duration of each ioctl.
//!
//! # Why the exposure controls are read and written here too
//!
//! The sensor's exposure and gain are not on the video node: they are `v4l2` controls on the
//! ISP's sub-device node (`/dev/v4l-subdev2` on this board), reached with `VIDIOC_G_CTRL` /
//! `VIDIOC_S_CTRL` and a `struct v4l2_control` (`__u32 id; __s32 value;`, 8 B). [`SensorControls`]
//! is that pair of ioctls and nothing else — the alternative is shelling out to `v4l2-ctl` from
//! the preview loop, i.e. spawning a process 20 times a second to set two integers.
//!
//! Both request numbers are `_IOWR('V', 27|28, struct v4l2_control)`, so they carry the struct's
//! 8 B size and are *derived* from `size_of` here, then pinned against the values the compile
//! probe read out of the real header (`0xC008561B` / `0xC008561C`, armv7 and x86-64 alike — the
//! struct has no pointer, so ILP32 and LP64 agree). The two ids are derived from their control
//! classes the same way: `V4L2_CID_EXPOSURE` is `V4L2_CID_BASE + 17` (the user class) and
//! `V4L2_CID_ANALOGUE_GAIN` is `V4L2_CID_IMAGE_SOURCE_CLASS_BASE + 3`, which is why they look
//! nothing alike despite being the two knobs the same sensor exposes.
//!
//! # Why the Y plane is a straight `width * height` copy
//!
//! `rkisp` reports `num_planes = 1` for NV12 — for the 960x540 mode the bring-up measured,
//! `Plane 0: bytesperline 960, sizeimage 777600`, i.e. one contiguous allocation holding Y
//! immediately followed by the interleaved CbCr (518400 + 259200); the default 1920x1080 comes
//! back the same shape, with a 2073600 B luma plane inside a 3110400 B plane 0. So the first
//! `width * height` bytes of the mapping *are* the luma plane, and a linear copy is correct, but only while three things
//! hold, each of which [`set_format`] refuses rather than assumes: exactly one plane (a split
//! format puts chroma in a different allocation), `bytesperline == width` (a padded stride makes
//! the luma rows non-contiguous), and no geometry/pixelformat substitution by the driver.
//!
//! # Why the structs are the 32-bit kernel's layout, spelled field by field
//!
//! The board's kernel is armv7, so the sizes the kernel compiles into these request numbers
//! are the ILP32 sizes. The trap is [`V4l2Buffer`]: its `m` member is
//! `union { __u32 offset; unsigned long userptr; struct v4l2_plane *planes; __s32 fd; }` and
//! on armv7 a pointer and an `unsigned long` are 4 B, so the union is 4 B and every `__u32`
//! around it stays put. Writing that member as a `u64` — which is *correct* for
//! `spi_ioc_transfer`'s `tx_buf` in [`crate::panel`], where the kernel really does declare
//! `__u64` — would force 8-byte alignment, push `length`/`reserved2` out by 4 B, make the
//! struct 80 B, and silently turn `VIDIOC_QUERYBUF`/`QBUF`/`DQBUF` into three *different*
//! ioctls (`errno` 25, `ENOTTY`, on the board). So no field here is a Rust-native pointer:
//! the `m` union is a `u32` (which the multiplanar path fills with the address of the plane
//! array, see [`plane_array_member`]), and `struct timeval` (two 32-bit `long`s on armv7) is
//! two `i32`s. That makes the layout identical on the armv7 target and on the 64-bit host the
//! tests run on, which is why the same assertions hold in both builds.
//!
//! The C header marks `v4l2_pix_format_mplane` and `v4l2_plane_pix_format`
//! `__attribute__((packed))`. Every member of both is naturally aligned in the order they
//! appear (5 `__u32`s, then 20-byte plane entries, then bytes), so `repr(C)` reproduces the
//! packed layout exactly — which the probe below confirms rather than assumes.
//!
//! Ground truth for every number below, read out of the real `<linux/videodev2.h>` with a
//! compile-only probe (`sizeof`/`offsetof` extracted from `.rodata`, computed once for the
//! armv7 EABI by clang and once for i386 by gcc — identical, as ILP32 requires):
//!
//! | type | size | offsets that matter |
//! |------|------|---------------------|
//! | `struct timeval` | 8 | — |
//! | `struct v4l2_timecode` | 16 | — |
//! | `struct v4l2_capability` | 104 | — |
//! | `struct v4l2_plane_pix_format` | 20 | — |
//! | `struct v4l2_pix_format_mplane` | 192 | `plane_fmt` 20, `num_planes` 180, `flags` 181, `quantization` 183, `reserved` 185 |
//! | `struct v4l2_format` | 204 | union (largest member `__u8 raw_data[200]`) at 4 |
//! | `struct v4l2_requestbuffers` | 20 | — |
//! | `struct v4l2_plane` | 60 | `length` 4, `m` 8, `data_offset` 12, `reserved` 16 |
//! | `struct v4l2_buffer` | 68 | `timestamp` 20, `timecode` 28, `memory` 48, `m` 52, `length` 56 |
//! | `struct v4l2_control` | 8 | `id` 0, `value` 4 |
//!
//! Note what the plane count does *not* change: `v4l2_pix_format_mplane` is 192 B, still under
//! the union's `raw_data[200]`, and `v4l2_plane`'s pointer member is still 4 B — so
//! `sizeof(v4l2_format)` stays 204 and `sizeof(v4l2_buffer)` stays 68, which is why **all
//! eight ioctl numbers are unchanged** by the move to multiplanar.

use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::raw::{c_int, c_ulong, c_void};
use std::os::unix::io::AsRawFd;
use std::ptr;

/// Mapped buffers to request. Two is the smallest queue that keeps the sensor streaming
/// while one frame is being copied out of its mapping: with one, the driver has nothing to
/// fill during the copy and the next `DQBUF` waits for a whole new frame.
pub const BUFFER_COUNT: u32 = 2;

/// Planes per buffer. `rkisp` reports `num_planes = 1` for NV12, and that is the only shape
/// this module copies: with one plane, Y and the interleaved CbCr are contiguous, so the Y
/// plane is the first `width * height` bytes of plane 0. [`set_format`] refuses anything else.
const PLANES: usize = 1;

/// `VIDEO_MAX_PLANES`, the `plane_fmt` array size inside `v4l2_pix_format_mplane`.
const VIDEO_MAX_PLANES: usize = 8;

/// The ISP's main capture node on this board: driver `rkisp_v7`, card `rkisp_mainpath`.
/// `video11` is what the bring-up found; `v4l2-ctl --list-devices` on the board is the
/// authority if it moves.
pub const DEFAULT_DEVICE: &str = "/dev/video11";
/// Capture **width**: 1920, the sensor's own 16:9 with [`DEFAULT_HEIGHT`].
///
/// The aspect ratio is the sensor's, and that is not a preference — it was bought twice. The
/// SC3336 is a 16:9 imager, and asking the ISP for a different ratio does not crop the frame: it
/// **rescales** it. A 1296x1296 request came back with the operator's first sentence being "the
/// picture is stretched vertically", and a square QR arrived as a tall rectangle — bad for aiming
/// and bad for decoding at the same time. The same mechanism once stretched a 640x480 request
/// 1.33x vertically, which is why the rule is now a comment on the constant instead of a lesson.
///
/// So the ratio stays native and **resolution** is the knob that raises a square symbol's
/// ceiling: a square QR is capped by the frame's *short* side, so 960x540 capped it at 540 px
/// (4.32 px/module over a v25 symbol's 125 modules with quiet zones — under the measured
/// 4.4 px/module floor, i.e. unscannable whatever the operator did), while 1920x1080 keeps 16:9
/// and lifts the ceiling to 1080 px, 8.6 px/module. The board measured 23.4 fps and a 2073600 B
/// luma plane for it, against 25.1 fps for 960x540.
pub const DEFAULT_WIDTH: u32 = 1920;
/// Capture height, see [`DEFAULT_WIDTH`]: 16:9, so `1920 x 9 / 16`.
pub const DEFAULT_HEIGHT: u32 = 1080;

/// The sub-device node the sensor's controls live on. `v4l2-ctl --list-ctrls -d /dev/v4l-subdev2`
/// on the board is the authority: `rkisp` puts `exposure` and `analogue_gain` there, not on the
/// video node.
pub const DEFAULT_SENSOR: &str = "/dev/v4l-subdev2";

/// Smallest `V4L2_CID_EXPOSURE` the sensor accepts, as its control reports it.
pub const EXPOSURE_MIN: u32 = 1;
/// Largest `V4L2_CID_EXPOSURE` the sensor accepts.
///
/// The range is the sensor's, read out of the control on the board (`min=1 max=1624`), not a
/// number this carrier invented: it is the total exposure budget the driver divides between
/// the lines and the frame, so 1624 is "as long as this sensor can stare".
pub const EXPOSURE_MAX: u32 = 1624;
/// Smallest `V4L2_CID_ANALOGUE_GAIN`, i.e. 1x.
pub const GAIN_MIN: u32 = 128;
/// Largest `V4L2_CID_ANALOGUE_GAIN` the sensor accepts (~778x).
pub const GAIN_MAX: u32 = 99_614;

// ---- include/uapi/asm-generic/ioctl.h --------------------------------------------
//
// `_IOC(dir, type, nr, size)` is
// `((dir) << _IOC_DIRSHIFT) | ((type) << _IOC_TYPESHIFT) | ((nr) << _IOC_NRSHIFT) | ((size) << _IOC_SIZESHIFT)`
// with NRSHIFT 0, TYPESHIFT 8, SIZESHIFT 16, DIRSHIFT 30 and `_IOC_NONE` 0 / `_IOC_WRITE` 1 /
// `_IOC_READ` 2. `_IOWR` is therefore `_IOC_READ|_IOC_WRITE`, and `size` is the size of the
// struct the third argument points at — which is why the computation below takes `size_of`.

/// `'V'`: the V4L2 ioctl type.
const V4L2_TYPE: u8 = b'V';
/// `_IOC_READ`.
const IOC_READ: u32 = 2;
/// `_IOC_WRITE`.
const IOC_WRITE: u32 = 1;

/// `_IOC(dir, type, nr, size)`, spelled once so every number below is derived, not copied.
const fn ioc(direction: u32, kind: u8, number: u8, size: usize) -> c_ulong {
    ((direction as c_ulong) << 30)
        | ((kind as c_ulong) << 8)
        | (number as c_ulong)
        | ((size as c_ulong) << 16)
}

/// `_IOR(type, nr, T)`: the kernel writes into the struct.
const fn ior(kind: u8, number: u8, size: usize) -> c_ulong {
    ioc(IOC_READ, kind, number, size)
}

/// `_IOW(type, nr, T)`: the kernel only reads the struct.
const fn iow(kind: u8, number: u8, size: usize) -> c_ulong {
    ioc(IOC_WRITE, kind, number, size)
}

/// `_IOWR(type, nr, T)`: the kernel reads the struct and writes its answer back into it.
const fn iowr(kind: u8, number: u8, size: usize) -> c_ulong {
    ioc(IOC_READ | IOC_WRITE, kind, number, size)
}

/// `_IOR('V', 0, struct v4l2_capability)`.
const VIDIOC_QUERYCAP: c_ulong = ior(V4L2_TYPE, 0, size_of::<V4l2Capability>());
/// `_IOWR('V', 5, struct v4l2_format)`.
const VIDIOC_S_FMT: c_ulong = iowr(V4L2_TYPE, 5, size_of::<V4l2Format>());
/// `_IOWR('V', 8, struct v4l2_requestbuffers)`.
const VIDIOC_REQBUFS: c_ulong = iowr(V4L2_TYPE, 8, size_of::<V4l2Requestbuffers>());
/// `_IOWR('V', 9, struct v4l2_buffer)`.
const VIDIOC_QUERYBUF: c_ulong = iowr(V4L2_TYPE, 9, size_of::<V4l2Buffer>());
/// `_IOWR('V', 15, struct v4l2_buffer)`.
const VIDIOC_QBUF: c_ulong = iowr(V4L2_TYPE, 15, size_of::<V4l2Buffer>());
/// `_IOWR('V', 17, struct v4l2_buffer)`.
const VIDIOC_DQBUF: c_ulong = iowr(V4L2_TYPE, 17, size_of::<V4l2Buffer>());
/// `_IOW('V', 18, int)` — the argument is an `enum v4l2_buf_type`, i.e. one `int`.
const VIDIOC_STREAMON: c_ulong = iow(V4L2_TYPE, 18, size_of::<c_int>());
/// `_IOW('V', 19, int)`.
const VIDIOC_STREAMOFF: c_ulong = iow(V4L2_TYPE, 19, size_of::<c_int>());
/// `_IOWR('V', 27, struct v4l2_control)`.
const VIDIOC_G_CTRL: c_ulong = iowr(V4L2_TYPE, 27, size_of::<V4l2Control>());
/// `_IOWR('V', 28, struct v4l2_control)`.
const VIDIOC_S_CTRL: c_ulong = iowr(V4L2_TYPE, 28, size_of::<V4l2Control>());

// The eight numbers the derivation above must produce on a 32-bit kernel. These are the
// values the probe read out of the header for the armv7 EABI; asserting them here means a
// layout edit that would otherwise surface as `ENOTTY` on the board fails the build instead.
// (A 64-bit kernel would answer different numbers for S_FMT and the v4l2_buffer ioctls,
// because `v4l2_buffer` grows to 88 B there: this carrier's target is armv7 only.)
//
// They are also the receipt for the multiplanar move: `v4l2_pix_format_mplane` (192 B) still
// fits inside the `v4l2_format` union and `v4l2_plane`'s pointer member is still one word, so
// 204 and 68 did not move — if a later edit makes one of these assertions fail, the
// multiplanar structs are no longer the kernel's.
const _: () = assert!(VIDIOC_QUERYCAP == 0x8068_5600);
const _: () = assert!(VIDIOC_S_FMT == 0xC0CC_5605);
const _: () = assert!(VIDIOC_REQBUFS == 0xC014_5608);
const _: () = assert!(VIDIOC_QUERYBUF == 0xC044_5609);
const _: () = assert!(VIDIOC_QBUF == 0xC044_560F);
const _: () = assert!(VIDIOC_DQBUF == 0xC044_5611);
const _: () = assert!(VIDIOC_STREAMON == 0x4004_5612);
const _: () = assert!(VIDIOC_STREAMOFF == 0x4004_5613);
// The two control ioctls: same encoding, 8-byte argument. Unlike `v4l2_buffer` these numbers do
// not move between 32- and 64-bit kernels, because `v4l2_control` holds no pointer and no long.
const _: () = assert!(VIDIOC_G_CTRL == 0xC008_561B);
const _: () = assert!(VIDIOC_S_CTRL == 0xC008_561C);

// ---- include/uapi/linux/videodev2.h ----------------------------------------------

/// `V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE`: the buffer type the multiplanar `pix_mp` path uses.
/// 9, not 1 — the single-planar value would address the `pix` half of the format union and a
/// different queue.
const V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE: u32 = 9;
/// `V4L2_MEMORY_MMAP`: buffers owned by the driver, mapped into this process.
const V4L2_MEMORY_MMAP: u32 = 1;
/// `V4L2_CAP_VIDEO_CAPTURE_MPLANE`: the capture capability this board's node has.
const V4L2_CAP_VIDEO_CAPTURE_MPLANE: u32 = 0x0000_1000;
/// `V4L2_CAP_VIDEO_CAPTURE`: the *single-planar* capability. Only ever used to make the
/// refusal specific when a node turns out to be the shape this module does not implement.
const V4L2_CAP_VIDEO_CAPTURE: u32 = 0x0000_0001;
/// `V4L2_CAP_STREAMING`: the device honours `REQBUFS(MMAP)` + `STREAMON` + `DQBUF`.
const V4L2_CAP_STREAMING: u32 = 0x0400_0000;
/// `V4L2_CAP_DEVICE_CAPS`: `device_caps` is filled in and is the answer to trust; the older
/// `capabilities` describes the whole driver.
const V4L2_CAP_DEVICE_CAPS: u32 = 0x8000_0000;
/// `V4L2_FIELD_ANY`: let the driver pick the field order. We never look at it — one NV12
/// frame is one raster either way — so asking for a specific one would only risk `EINVAL`.
const V4L2_FIELD_ANY: u32 = 0;
/// `v4l2_fourcc('N', 'V', '1', '2')`, little-endian: `'N' | 'V' << 8 | '1' << 16 | '2' << 24`.
const V4L2_PIX_FMT_NV12: u32 =
    (b'N' as u32) | ((b'V' as u32) << 8) | ((b'1' as u32) << 16) | ((b'2' as u32) << 24);

// ---- control ids ------------------------------------------------------------------
//
// A control id is `V4L2_CTRL_CLASS_<CLASS> | 0x900 | index`, so the two knobs of one sensor sit
// in two different classes and look nothing alike. Deriving them here (rather than pasting the
// two literals out of the header) is the same rule the ioctl numbers follow: the class base and
// the index are the facts, the id is arithmetic.

/// `V4L2_CID_BASE`: the user class's first control id (`V4L2_CTRL_CLASS_USER` | 0x900).
const V4L2_CID_BASE: u32 = 0x0098_0900;
/// `V4L2_CID_EXPOSURE` = `V4L2_CID_BASE + 17`. Range on this sensor: 1..=1624.
const V4L2_CID_EXPOSURE: u32 = V4L2_CID_BASE + 17;
/// `V4L2_CID_IMAGE_SOURCE_CLASS_BASE`: the image-source class's first control id
/// (`V4L2_CTRL_CLASS_IMAGE_SOURCE` | 0x900).
const V4L2_CID_IMAGE_SOURCE_CLASS_BASE: u32 = 0x009E_0900;
/// `V4L2_CID_ANALOGUE_GAIN` = `V4L2_CID_IMAGE_SOURCE_CLASS_BASE + 3`. 128 is 1x; range on this
/// sensor is 128..=99614.
const V4L2_CID_ANALOGUE_GAIN: u32 = V4L2_CID_IMAGE_SOURCE_CLASS_BASE + 3;

// The ids the compile probe read out of the real header, and the class each one belongs to: a
// wrong index or a wrong class base moves one of these numbers, and pinning both the id and the
// class makes the failure name which half was wrong.
const _: () = assert!(V4L2_CID_EXPOSURE == 0x0098_0911);
const _: () = assert!(V4L2_CID_ANALOGUE_GAIN == 0x009E_0903);
const _: () = assert!(V4L2_CID_EXPOSURE & 0xFFFF_0000 == 0x0098_0000);
const _: () = assert!(V4L2_CID_ANALOGUE_GAIN & 0xFFFF_0000 == 0x009E_0000);

// ---- include/uapi/asm-generic/mman-common.h --------------------------------------
//
// Memory protection and mapping flags are the generic ones on armv7 (there is no
// arch-specific override for these three in `arch/arm`).

/// `PROT_READ`.
const PROT_READ: c_int = 0x1;
/// `PROT_WRITE`: the driver writes frames into the mapping.
const PROT_WRITE: c_int = 0x2;
/// `MAP_SHARED`: the frames the driver fills must be visible in this mapping.
const MAP_SHARED: c_int = 0x01;
/// `MAP_FAILED`, the one pointer value `mmap` returns on failure (`(void *)-1`).
const MAP_FAILED: isize = -1;

// ---- include/uapi/asm-generic/fcntl.h -------------------------------------------

/// `O_NONBLOCK`: a `DQBUF` with no ready frame returns `EAGAIN` instead of waiting.
const O_NONBLOCK: c_int = 0x0000_0800;
/// `F_GETFL`: read the file status flags, including `O_NONBLOCK`.
const F_GETFL: c_int = 3;
/// `F_SETFL`: replace the mutable file status flags.
const F_SETFL: c_int = 4;

// ---- `off_t` ---------------------------------------------------------------------
//
// The one type in this file whose width depends on the C library rather than on the kernel,
// and getting it wrong is silent: the last argument of `mmap` is a *stack* argument, so a
// 4-byte declaration where the libc reads 8 leaves the high half to whatever was on the stack.
//
//  * musl — this carrier's target (armv7-unknown-linux-musleabihf) — only has the 64-bit
//    `off_t`. Verified against the libc we actually link: `mmap.lo` out of the target's own
//    `libc.a` opens with `push {r4,r5,r6,r7,lr}` / `sub sp,#20` and then
//    `ldrd r7, r5, [sp, #48]`, i.e. it reads an 8-byte, 8-byte-aligned `off` at argument
//    slot +8 (4 B of alignment padding after `fd`), and builds the `mmap2` page offset from
//    both halves (`lsrs r7`,`orr.w r5, r7, r5, lsl #20`) before `svc #192`.
//  * a 32-bit glibc (`armv7-unknown-linux-gnueabihf`, also a target of this workspace) has
//    the legacy 32-bit `off_t` unless `_FILE_OFFSET_BITS=64`, and its `mmap` is that version.
//  * the 64-bit host the tests run on has `off_t` == `long`.
#[cfg(target_env = "musl")]
type OffT = i64;
#[cfg(all(not(target_env = "musl"), target_pointer_width = "64"))]
type OffT = i64;
#[cfg(all(not(target_env = "musl"), target_pointer_width = "32"))]
type OffT = i32;

extern "C" {
    /// `int fcntl(int fd, int cmd, ...)`.
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;

    /// `int ioctl(int fd, unsigned long request, ...)`.
    ///
    /// Declared rather than pulled from a crate, for the same reason as in [`crate::panel`]:
    /// both glibc and musl export the symbol, and the request number itself carries the
    /// argument's direction and size, so the variadic tail is exactly how the ABI is spoken.
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;

    /// `void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset)`.
    ///
    /// The mapping is handed out by the video node itself: `MAP_SHARED` at the offset
    /// `VIDIOC_QUERYBUF` reported for plane 0, which is how MMAP streaming works — the kernel
    /// and this process look at the same pages.
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: OffT,
    ) -> *mut c_void;

    /// `int munmap(void *addr, size_t length)`.
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
}

/// `struct timeval`: two `long`s, which is 8 B on armv7 (and 8 B of `i32` here on purpose —
/// a 64-bit `timeval` would move every field after it, see the module docs).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Timeval {
    tv_sec: i32,
    tv_usec: i32,
}

/// `struct v4l2_timecode`: the SMPTE timecode a frame carries, if it carries one. Never read
/// here, but it sits between `timestamp` and `sequence`, so it is part of the layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct V4l2Timecode {
    kind: u32,
    flags: u32,
    frames: u8,
    seconds: u8,
    minutes: u8,
    hours: u8,
    userbits: [u8; 4],
}

/// `struct v4l2_capability`: what the node says it is. `driver` is the string a board run
/// shows as `rkisp_v7` and `card` as `rkisp_mainpath`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct V4l2Capability {
    driver: [u8; 16],
    card: [u8; 32],
    bus_info: [u8; 32],
    version: u32,
    capabilities: u32,
    device_caps: u32,
    reserved: [u32; 3],
}

/// `struct v4l2_plane_pix_format`: one plane's format.
///
/// 4 + 4 + 6 x 2 = **20** B: `reserved` is `__u16[6]`, i.e. 12 bytes, not 6 — that tally is
/// what makes the 192 below right, and it is the one number a quick reading of the header
/// gets wrong.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct V4l2PlanePixFormat {
    sizeimage: u32,
    bytesperline: u32,
    reserved: [u16; 6],
}

/// `struct v4l2_pix_format_mplane`: the `pix_mp` half of `v4l2_format`'s `fmt` union.
///
/// 5 x `__u32` (0..20) + `plane_fmt[8]` x 20 (20..180), then `num_planes` at 180, `flags` 181,
/// `ycbcr_enc` 182 (`union` with `hsv_enc`), `quantization` 183, `xfer_func` 184,
/// `reserved[7]` 185..192. Total **192** B.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct V4l2PixFormatMplane {
    width: u32,
    height: u32,
    pixelformat: u32,
    field: u32,
    colorspace: u32,
    plane_fmt: [V4l2PlanePixFormat; VIDEO_MAX_PLANES],
    num_planes: u8,
    flags: u8,
    /// `union { __u8 ycbcr_enc; __u8 hsv_enc; }` — one byte, two names.
    ycbcr_enc: u8,
    quantization: u8,
    xfer_func: u8,
    reserved: [u8; 7],
}

/// `struct v4l2_format`: a buffer type tag plus the `fmt` union.
///
/// The union is spelled as its `pix_mp` member followed by the rest of its largest member
/// (`__u8 raw_data[200]`, so 200 - 192 = 8 B of tail). A real Rust `union` would say the same
/// thing, but it would put an `unsafe` on every field access for no gain: this carrier only
/// ever asks the multiplanar question.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct V4l2Format {
    kind: u32,
    pix_mp: V4l2PixFormatMplane,
    tail: [u8; 200 - size_of::<V4l2PixFormatMplane>()],
}

/// `struct v4l2_requestbuffers`: how many driver-owned buffers to set up.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct V4l2Requestbuffers {
    count: u32,
    kind: u32,
    memory: u32,
    capabilities: u32,
    flags: u8,
    reserved: [u8; 3],
}

/// `struct v4l2_plane`: one plane of one buffer, **60 B** in the 32-bit layout.
///
/// This is what `QUERYBUF` fills (per-plane `length` and `m.mem_offset`), what `DQBUF` fills
/// (`bytesused`) and what `QBUF` reads. In the multiplanar API the buffer no longer carries
/// either of those numbers: `buffer.length` becomes the plane count and `buffer.m` becomes a
/// pointer to an array of these.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct V4l2Plane {
    bytesused: u32,
    length: u32,
    /// `union { __u32 mem_offset; unsigned long userptr; __s32 fd; }` — 4 B on armv7. The
    /// MMAP path uses `mem_offset`, which is the offset to hand to `mmap`.
    mem_offset: u32,
    data_offset: u32,
    reserved: [u32; 11],
}

/// `struct v4l2_buffer` in the 32-bit kernel's layout — see the module docs for why `m` is a
/// `u32` and `timestamp` is two `i32`s instead of a pointer and a libc `timeval`.
///
/// Field names follow the kernel's except where a Rust keyword gets in the way (`type` becomes
/// `kind`). Two of them mean something different here than in the single-planar API:
/// `length` is the **plane count** and `m` is the **address of the plane array**.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct V4l2Buffer {
    index: u32,
    kind: u32,
    /// Unused on the multiplanar capture path — the byte count lives in
    /// [`V4l2Plane::bytesused`] — but part of the struct, so it stays in the layout.
    bytesused: u32,
    flags: u32,
    field: u32,
    timestamp: Timeval,
    timecode: V4l2Timecode,
    sequence: u32,
    memory: u32,
    /// `union { __u32 offset; unsigned long userptr; struct v4l2_plane *planes; __s32 fd; } m`
    /// — 4 B for all four on armv7. Holds the address of the caller's `[V4l2Plane; PLANES]`
    /// (the `planes` member); see [`plane_array_member`].
    m: u32,
    /// The number of planes in the array `m` points at — not a byte count.
    length: u32,
    reserved2: u32,
    /// The anonymous `union { __s32 request_fd; __u32 reserved; }` the kernel appended for
    /// the request API. Trailing, so its presence only costs these 4 B.
    request_fd: i32,
}

/// `struct v4l2_control`: one control's id and value.
///
/// `__u32 id; __s32 value;` — 8 B, no padding, no pointer: the same layout on armv7 and on a
/// 64-bit host, which is why the tests below can assert it in both builds. `value` is signed in
/// the header (a control may be negative); neither control this carrier touches is, so
/// [`SensorControls`] refuses a negative answer instead of casting it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct V4l2Control {
    id: u32,
    value: i32,
}

// Layout receipts for the 32-bit target, checked at compile time.
const _: () = assert!(size_of::<Timeval>() == 8);
const _: () = assert!(size_of::<V4l2Timecode>() == 16);
const _: () = assert!(size_of::<V4l2Capability>() == 104);
const _: () = assert!(size_of::<V4l2PlanePixFormat>() == 20);
const _: () = assert!(size_of::<V4l2PixFormatMplane>() == 192);
const _: () = assert!(size_of::<V4l2Format>() == 204);
const _: () = assert!(size_of::<V4l2Requestbuffers>() == 20);
const _: () = assert!(size_of::<V4l2Plane>() == 60);
const _: () = assert!(size_of::<V4l2Buffer>() == 68);
const _: () = assert!(size_of::<V4l2Control>() == 8);
const _: () = assert!(VIDEO_MAX_PLANES == 8);
const _: () = assert!(offset_of!(V4l2Format, pix_mp) == 4);
const _: () = assert!(offset_of!(V4l2PixFormatMplane, plane_fmt) == 20);
const _: () = assert!(offset_of!(V4l2PixFormatMplane, num_planes) == 180);
const _: () = assert!(offset_of!(V4l2PixFormatMplane, flags) == 181);
const _: () = assert!(offset_of!(V4l2PixFormatMplane, quantization) == 183);
const _: () = assert!(offset_of!(V4l2PixFormatMplane, reserved) == 185);
const _: () = assert!(offset_of!(V4l2Plane, length) == 4);
const _: () = assert!(offset_of!(V4l2Plane, mem_offset) == 8);
const _: () = assert!(offset_of!(V4l2Plane, data_offset) == 12);
const _: () = assert!(offset_of!(V4l2Plane, reserved) == 16);
const _: () = assert!(offset_of!(V4l2Buffer, timestamp) == 20);
const _: () = assert!(offset_of!(V4l2Buffer, timecode) == 28);
const _: () = assert!(offset_of!(V4l2Buffer, memory) == 48);
const _: () = assert!(offset_of!(V4l2Buffer, m) == 52);
const _: () = assert!(offset_of!(V4l2Buffer, length) == 56);
const _: () = assert!(offset_of!(V4l2Buffer, request_fd) == 64);
const _: () = assert!(offset_of!(V4l2Control, id) == 0);
const _: () = assert!(offset_of!(V4l2Control, value) == 4);

/// The plane array's address as the `m` union's `planes` member.
///
/// **The array has to be live across the ioctl.** The kernel copies one `struct v4l2_plane`
/// per plane *into* it on `QUERYBUF`/`DQBUF` and *out* of it on `QBUF`, and it does so while
/// the ioctl runs. So every caller owns its array as a local in the same scope as the call
/// ([`map_buffer`], [`queue_buffer`], [`dequeue`]) and never stores this value anywhere: the
/// `&mut` borrow ends as soon as the address is taken, and Rust keeps the array alive to the
/// end of that scope, i.e. past the ioctl. Nothing in the kernel keeps the pointer either —
/// each of those three calls copies the plane fields in or out and returns.
///
/// `usize -> u32` is lossless on the only target that can make these calls (armv7, 32-bit). A
/// 64-bit build type-checks this module — the host tests do — but can never get past `open`,
/// because the struct sizes it would hand the kernel are the 32-bit ones asserted above.
fn plane_array_member(planes: &mut [V4l2Plane; PLANES]) -> u32 {
    planes.as_mut_ptr() as usize as u32
}

/// One driver buffer mapped into this process.
///
/// Owns the mapping: dropping it unmaps, which is what makes an `open` that fails halfway
/// leave nothing behind. `Camera` never unmaps by hand.
struct MappedBuffer {
    ptr: *mut c_void,
    len: usize,
}

impl Drop for MappedBuffer {
    fn drop(&mut self) {
        // SAFETY: `ptr`/`len` are exactly what `mmap` returned for this mapping and nothing
        // else ever munmaps them (the value owns it), so this is one unmap of one live
        // mapping. The return value is ignored on purpose: `Drop` cannot report, and a
        // failing `munmap` (the device went away) leaves nothing to retry.
        unsafe {
            munmap(self.ptr, self.len);
        }
    }
}

/// An open V4L2 capture node with [`BUFFER_COUNT`] buffers mapped and streaming.
///
/// Deliberately not `Send`/`Sync` (it owns raw mappings and a file descriptor): the carrier is
/// single-threaded and nothing here claims otherwise.
pub struct Camera {
    /// The path as the operator gave it, for error messages only.
    device: String,
    /// `v4l2_capability.driver` as the kernel reported it (`rkisp_v7` on this board), kept as
    /// the raw NUL-padded bytes and read through [`Camera::driver`]: the first line of a board
    /// run is "which node did I actually get", and that string answers it.
    driver: [u8; 16],
    /// `v4l2_capability.card` (`rkisp_mainpath`), see [`Camera::card`].
    card: [u8; 32],
    width: u32,
    height: u32,
    /// `[Option<_>; BUFFER_COUNT]` rather than a `Vec`: a fixed queue size is what MMAP
    /// streaming is, and it keeps the device path allocation-free.
    buffers: [Option<MappedBuffer>; BUFFER_COUNT as usize],
    /// Whether `STREAMON` succeeded: only then does `Drop` owe a `STREAMOFF`.
    streaming: bool,
    /// Owns the video node fd. Declared **last** on purpose: fields drop in declaration
    /// order, so the mappings above are released before the fd behind them is closed, and
    /// `Drop`'s `STREAMOFF` runs before either.
    file: File,
}

impl Camera {
    /// Open `device`, negotiate NV12 at `width`x`height` through the multiplanar API, request
    /// and map [`BUFFER_COUNT`] MMAP buffers, queue them all and start the stream.
    ///
    /// Every step reports its own failure with the device path and the ioctl name, because
    /// the ways this board bites — no `/dev/video11` until `rkisp` is loaded, a node whose
    /// capability bits say it is the wrong shape, an ISP that answers `EBUSY` while another
    /// process streams — are all "this failed" with a different cause. Nothing panics.
    pub fn open(device: &str, width: u32, height: u32) -> io::Result<Camera> {
        if width == 0 || height == 0 {
            return Err(io::Error::other(format!(
                "{device}: a {width}x{height} capture has no pixels"
            )));
        }
        // Read-write, not read-only: the node is where the driver is told what to do.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(device)
            .map_err(|e| io::Error::new(e.kind(), format!("{device}: cannot open: {e}")))?;
        let fd = file.as_raw_fd();

        let capability = query_capability(fd, device)?;
        let pix_mp = set_format(fd, device, width, height)?;
        request_buffers(fd, device)?;

        let mut buffers: [Option<MappedBuffer>; BUFFER_COUNT as usize] =
            [const { None }; BUFFER_COUNT as usize];
        for (index, slot) in buffers.iter_mut().enumerate() {
            *slot = Some(map_buffer(fd, device, index as u32)?);
        }
        for (index, slot) in buffers.iter().enumerate() {
            // The plane length the driver reported for this buffer, handed back on `QBUF`.
            let mapped = slot.as_ref().map_or(0, |mapped| mapped.len);
            let length = u32::try_from(mapped).map_err(|_| {
                io::Error::other(format!(
                    "{device}: a mapped buffer is {mapped} B, which does not fit the kernel's \
                     __u32 length"
                ))
            })?;
            queue_buffer(fd, device, index as u32, length)?;
        }
        stream_on(fd, device)?;

        Ok(Camera {
            device: String::from(device),
            driver: capability.driver,
            card: capability.card,
            width: pix_mp.width,
            height: pix_mp.height,
            buffers,
            streaming: true,
            file,
        })
    }

    /// `v4l2_capability.driver` (`rkisp_v7` on this board).
    pub fn driver(&self) -> &str {
        c_string(&self.driver)
    }

    /// `v4l2_capability.card`, i.e. which node of that driver this is
    /// (`rkisp_mainpath` on this board).
    pub fn card(&self) -> &str {
        c_string(&self.card)
    }

    /// Bytes in the Y plane of one frame: `width * height`, no chroma.
    pub fn y_bytes(&self) -> usize {
        self.width as usize * self.height as usize
    }

    /// The capture width the driver settled on (which [`Camera::open`] has already refused to
    /// let differ from the requested one, so this is the operator's `--width`).
    pub fn width(&self) -> u32 {
        self.width
    }

    /// The capture height, see [`Camera::width`].
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Discard every frame already waiting in the driver without reading its pixels.
    ///
    /// The camera keeps streaming while product pages are shown, so a new scan can otherwise
    /// dequeue a frame captured before the page transition. Collect at most [`BUFFER_COUNT`]
    /// frames without requeueing, then return every buffer to the driver. The fixed bound keeps
    /// a continuously streaming driver from making the drain run forever.
    pub fn drain_queued(&mut self) -> io::Result<()> {
        let fd = self.file.as_raw_fd();
        with_nonblocking(fd, &self.device, || {
            drain_buffers(
                || dequeue(fd, &self.device).map(|(index, _bytesused)| index),
                |index| {
                    let length = self.plane_length(index)?;
                    queue_buffer(fd, &self.device, index, length)
                },
            )
        })
    }

    /// Dequeue one frame, copy its Y plane into `out`, and hand the buffer straight back to
    /// the driver.
    ///
    /// Returns the number of bytes copied ([`Camera::y_bytes`]). `out` shorter than the plane
    /// is a caller bug and comes back as an error, not a panic and not a partial frame — a
    /// half-copied QR image would decode into nothing and look like a camera fault.
    pub fn capture_y(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let y_bytes = self.y_bytes();
        if out.len() < y_bytes {
            return Err(io::Error::other(format!(
                "{}: the Y plane of a {}x{} frame is {y_bytes} B, but the output slice is {} B",
                self.device,
                self.width,
                self.height,
                out.len()
            )));
        }
        let fd = self.file.as_raw_fd();
        // `bytesused` comes out of plane 0, not out of the buffer: in the multiplanar API the
        // buffer's own `bytesused` is not filled in.
        let (index, bytesused) = dequeue(fd, &self.device)?;

        let copied = self.copy_y(index, bytesused as usize, out, y_bytes);
        // The buffer goes back to the driver whatever the frame was worth: a buffer that is
        // not requeued is a buffer the queue never gets again, so one bad frame would turn
        // every later `capture_y` into a wait for a buffer that is never coming.
        let requeue = self
            .plane_length(index)
            .and_then(|length| queue_buffer(fd, &self.device, index, length));
        requeue.and(copied)
    }

    /// Copy `y_bytes` of luma out of buffer `index`.
    fn copy_y(
        &self,
        index: u32,
        bytesused: usize,
        out: &mut [u8],
        y_bytes: usize,
    ) -> io::Result<usize> {
        let buffer = self.buffer(index)?;
        if buffer.len < y_bytes || bytesused < y_bytes {
            return Err(io::Error::other(format!(
                "{}: buffer {index} holds {} B of a {y_bytes} B Y plane (mapped {})",
                self.device, bytesused, buffer.len
            )));
        }
        // SAFETY: `buffer.ptr` is a live mapping of `buffer.len` bytes (owned by `buffer`,
        // which outlives this copy) and the checks above established `y_bytes <= buffer.len`;
        // `out` is a distinct, writable `&mut [u8]` of at least `y_bytes` bytes, checked by
        // the caller, so source and destination cannot overlap.
        unsafe {
            ptr::copy_nonoverlapping(buffer.ptr as *const u8, out.as_mut_ptr(), y_bytes);
        }
        Ok(y_bytes)
    }

    /// The mapping for buffer `index`.
    fn buffer(&self, index: u32) -> io::Result<&MappedBuffer> {
        self.buffers
            .get(index as usize)
            .and_then(Option::as_ref)
            .ok_or_else(|| {
                io::Error::other(format!(
                    "{}: the driver dequeued buffer {index}, which this camera never mapped",
                    self.device
                ))
            })
    }

    /// The mapped length of buffer `index`, as the kernel's per-plane `__u32 length`.
    fn plane_length(&self, index: u32) -> io::Result<u32> {
        let buffer = self.buffer(index)?;
        u32::try_from(buffer.len).map_err(|_| {
            io::Error::other(format!(
                "{}: buffer {index} is {} B, which does not fit the kernel's __u32 length",
                self.device, buffer.len
            ))
        })
    }
}

/// Not derived: what a diagnostic line wants is the node, the negotiated geometry and
/// whether the stream is running — not the addresses of two raw mappings.
impl core::fmt::Debug for Camera {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Camera")
            .field("device", &self.device)
            .field("driver", &self.driver())
            .field("card", &self.card())
            .field("width", &self.width)
            .field("height", &self.height)
            .field("buffers", &self.buffers.iter().flatten().count())
            .field("streaming", &self.streaming)
            .finish()
    }
}

impl Drop for Camera {
    fn drop(&mut self) {
        if self.streaming {
            let mut kind: c_int = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE as c_int;
            // SAFETY: `ioctl` is the C library's variadic entry point and
            // `VIDIOC_STREAMOFF` is `_IOW('V', 19, int)`, so the third argument is a pointer
            // to the single `int` buffer type the kernel reads — a local that outlives the
            // call. The fd is still open: `file` is a field, so it drops after this method.
            unsafe {
                ioctl(
                    self.file.as_raw_fd(),
                    VIDIOC_STREAMOFF,
                    &mut kind as *mut c_int as *mut c_void,
                );
            }
            self.streaming = false;
        }
        // A failing STREAMOFF has nothing to report and nothing to undo, so it is not checked.
        // Then the fields drop in declaration order: the mappings unmap themselves, and the
        // fd (`file`, declared last) closes after them — a mapping must not outlive its fd
        // by more than it has to, and none of this may happen before STREAMOFF.
    }
}

/// The sensor's exposure and gain, through the `subdev` node they live on.
///
/// Not `Camera`'s method on purpose: the controls are on a *different* file (`/dev/v4l-subdev2`,
/// a sub-device node), and a camera run that never touches exposure — `--capture-frame` — must
/// not need it to exist. Opening the two is therefore two calls, and each reports its own node in
/// its own error line.
pub struct SensorControls {
    /// The path as the operator gave it, for error messages only.
    device: String,
    /// Owns the sub-device fd.
    file: File,
}

impl SensorControls {
    /// Open `device` and prove both controls are there.
    ///
    /// Both are read once at open time so that a node without them fails here, naming the node
    /// and the id, instead of failing inside the preview loop's first adjustment — "this subdev
    /// has no `analogue_gain`" is a startup fact, not a per-frame one.
    pub fn open(device: &str) -> io::Result<SensorControls> {
        // Read-only would be enough for `G_CTRL` but not for `S_CTRL`, and the node is the same
        // file: one open, both directions.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(device)
            .map_err(|e| io::Error::new(e.kind(), format!("{device}: cannot open: {e}")))?;
        let mut controls = SensorControls {
            device: String::from(device),
            file,
        };
        controls.exposure()?;
        controls.gain()?;
        Ok(controls)
    }

    /// `VIDIOC_G_CTRL` on `V4L2_CID_EXPOSURE`.
    pub fn exposure(&mut self) -> io::Result<u32> {
        self.get(
            V4L2_CID_EXPOSURE,
            "V4L2_CID_EXPOSURE",
            EXPOSURE_MIN,
            EXPOSURE_MAX,
        )
    }

    /// `VIDIOC_G_CTRL` on `V4L2_CID_ANALOGUE_GAIN`.
    pub fn gain(&mut self) -> io::Result<u32> {
        self.get(
            V4L2_CID_ANALOGUE_GAIN,
            "V4L2_CID_ANALOGUE_GAIN",
            GAIN_MIN,
            GAIN_MAX,
        )
    }

    /// `VIDIOC_S_CTRL` on `V4L2_CID_EXPOSURE`.
    pub fn set_exposure(&mut self, value: u32) -> io::Result<()> {
        self.set(
            V4L2_CID_EXPOSURE,
            "V4L2_CID_EXPOSURE",
            value,
            EXPOSURE_MIN,
            EXPOSURE_MAX,
        )
    }

    /// `VIDIOC_S_CTRL` on `V4L2_CID_ANALOGUE_GAIN`.
    pub fn set_gain(&mut self, value: u32) -> io::Result<()> {
        self.set(
            V4L2_CID_ANALOGUE_GAIN,
            "V4L2_CID_ANALOGUE_GAIN",
            value,
            GAIN_MIN,
            GAIN_MAX,
        )
    }

    /// Read one control and check the answer is the unsigned range this carrier expects.
    ///
    /// The driver answers in `__s32`; a negative or out-of-range answer means the id is not the
    /// control believed to be here (or the sensor reports a different range than the one the
    /// bring-up measured), and either way the honest answer is a line naming the id rather than a
    /// value the auto-exposure loop would then act on.
    fn get(&mut self, id: u32, name: &str, min: u32, max: u32) -> io::Result<u32> {
        let mut control = V4l2Control { id, value: 0 };
        ioctl_rw(
            self.file.as_raw_fd(),
            VIDIOC_G_CTRL,
            "VIDIOC_G_CTRL",
            &self.device,
            &mut control,
        )
        .map_err(|e| io::Error::new(e.kind(), format!("{e} ({name})")))?;
        let value = u32::try_from(control.value).map_err(|_| {
            io::Error::other(format!(
                "{}: {name} answered {} which is negative; this carrier reads it as an unsigned \
                 count in {min}..={max}",
                self.device, control.value
            ))
        })?;
        if !(min..=max).contains(&value) {
            return Err(io::Error::other(format!(
                "{}: {name} answered {value}, outside the measured range {min}..={max}; is this \
                 the sensor the bring-up measured?",
                self.device
            )));
        }
        Ok(value)
    }

    /// Write one control, refusing a value outside the measured range before the ioctl runs.
    ///
    /// The refusal is local so that a bug in a controller shows up as "asked for 2000, past the
    /// 1..=1624 this sensor accepts" instead of as an `EINVAL` that looks like a broken node.
    fn set(&mut self, id: u32, name: &str, value: u32, min: u32, max: u32) -> io::Result<()> {
        if !(min..=max).contains(&value) {
            return Err(io::Error::other(format!(
                "{}: {name} = {value} is outside the measured range {min}..={max}",
                self.device
            )));
        }
        let mut control = V4l2Control {
            id,
            // In range and bounded by 99614, so this cannot lose a value.
            value: value as i32,
        };
        ioctl_rw(
            self.file.as_raw_fd(),
            VIDIOC_S_CTRL,
            "VIDIOC_S_CTRL",
            &self.device,
            &mut control,
        )
        .map_err(|e| io::Error::new(e.kind(), format!("{e} ({name})")))
    }
}

/// Not derived, for the same reason as [`Camera`]'s: a diagnostic wants the node, not the fd.
impl core::fmt::Debug for SensorControls {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SensorControls")
            .field("device", &self.device)
            .finish()
    }
}

/// One `_IOWR`/`_IOR` ioctl: hand the kernel a pointer to `arg` and let it answer in place.
///
/// Every V4L2 call in this file has that shape — the request number already carries the
/// direction and the struct size — so the wrapper only has to name the ioctl in its error.
fn ioctl_rw<T>(
    fd: c_int,
    request: c_ulong,
    name: &str,
    device: &str,
    arg: &mut T,
) -> io::Result<()> {
    // SAFETY: `ioctl` is the C library's variadic entry point (declared above). The ABI
    // relied on is the kernel's: each caller passes the request number computed from the
    // same `T` it points at (see the `_IOC` derivation and the `size_of` assertions), so the
    // kernel copies exactly `size_of::<T>()` bytes in, writes back what it has to, and
    // `arg` is a live local/field borrow that outlives the call.
    let rc = unsafe { ioctl(fd, request, arg as *mut T as *mut c_void) };
    if rc < 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("{device}: ioctl {name} failed: {error}"),
        ));
    }
    Ok(())
}

/// Add Linux's nonblocking status bit without disturbing the fd's other flags.
const fn nonblocking_flags(flags: c_int) -> c_int {
    flags | O_NONBLOCK
}

/// `F_GETFL`: the fd's current file status flags.
fn file_flags(fd: c_int, device: &str) -> io::Result<c_int> {
    // SAFETY: `F_GETFL` takes no optional argument; `fcntl` only reads the descriptor's
    // status and returns it (or -1 with errno), so there is no pointer for the kernel to
    // dereference.
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("{device}: fcntl F_GETFL failed: {error}"),
        ));
    }
    Ok(flags)
}

/// `F_SETFL`: replace the fd's mutable file status flags.
fn set_file_flags(fd: c_int, flags: c_int, device: &str) -> io::Result<()> {
    // SAFETY: `F_SETFL` consumes exactly one `int` variadic argument. `flags` has that C
    // type and is passed by value; there is no pointer or borrowed memory involved.
    let rc = unsafe { fcntl(fd, F_SETFL, flags) };
    if rc < 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("{device}: fcntl F_SETFL failed: {error}"),
        ));
    }
    Ok(())
}

/// Run one operation with `O_NONBLOCK` set, restoring the original flags on every path.
fn with_nonblocking<T>(
    fd: c_int,
    device: &str,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let original = file_flags(fd, device)?;
    let result = (|| {
        set_file_flags(fd, nonblocking_flags(original), device)?;
        operation()
    })();
    // Restore even when enabling nonblocking mode or the operation failed. If both the
    // operation and restoration fail, retain the operation's error as the primary cause.
    let restored = set_file_flags(fd, original, device);
    match result {
        Ok(value) => restored.map(|()| value),
        Err(error) => Err(error),
    }
}

/// Collect at most [`BUFFER_COUNT`] buffer indices, then requeue every collected buffer.
///
/// Requeueing is deliberately separate from dequeueing: a streaming driver could otherwise
/// refill a just-requeued buffer forever. Cleanup is best-effort after the first error, which
/// remains the returned error.
fn drain_buffers(
    mut dequeue: impl FnMut() -> io::Result<u32>,
    mut requeue: impl FnMut(u32) -> io::Result<()>,
) -> io::Result<()> {
    let mut indices = [None; BUFFER_COUNT as usize];
    let mut count = 0;
    let mut first_error = None;

    for slot in &mut indices {
        match dequeue() {
            Ok(index) => {
                *slot = Some(index);
                count += 1;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => {
                first_error = Some(error);
                break;
            }
        }
    }

    for index in indices[..count].iter().flatten() {
        if let Err(error) = requeue(*index) {
            first_error.get_or_insert(error);
        }
    }

    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Why `caps` is not a multiplanar streaming capture node, or `None` if it is.
///
/// Pure, and separate from the ioctl, so a host test can pin the decision for the shapes that
/// matter: the caps this board actually reports (`0x04201000`, accepted) and the single-planar
/// shape (refused by name — this carrier implements the multiplanar path the rkisp family
/// requires, and a second API would be a second untested path).
fn caps_problem(caps: u32) -> Option<&'static str> {
    if caps & V4L2_CAP_VIDEO_CAPTURE_MPLANE == 0 {
        return Some(if caps & V4L2_CAP_VIDEO_CAPTURE != 0 {
            "it offers single-planar V4L2_CAP_VIDEO_CAPTURE, and this carrier implements the \
             multiplanar path only"
        } else {
            "it does not offer V4L2_CAP_VIDEO_CAPTURE_MPLANE"
        });
    }
    if caps & V4L2_CAP_STREAMING == 0 {
        return Some("it does not offer V4L2_CAP_STREAMING, so MMAP streaming is unavailable");
    }
    None
}

/// `VIDIOC_QUERYCAP`, then check the node is a multiplanar streaming capture device.
///
/// The check is what turns "the wrong `/dev/videoN`" into one line instead of an `EINVAL`
/// from a later ioctl: on this board `video11` is the ISP's main path but the neighbouring
/// nodes are parameter/metadata nodes that answer `QUERYCAP` happily and refuse `S_FMT`.
///
/// Returns the capability so its `driver`/`card` strings can travel with the [`Camera`]: a
/// board receipt that cannot say which driver answered is a receipt that cannot distinguish
/// `rkisp_mainpath` from a stub node.
fn query_capability(fd: c_int, device: &str) -> io::Result<V4l2Capability> {
    let mut capability = V4l2Capability::default();
    ioctl_rw(
        fd,
        VIDIOC_QUERYCAP,
        "VIDIOC_QUERYCAP",
        device,
        &mut capability,
    )?;
    // `V4L2_CAP_DEVICE_CAPS` means `device_caps` describes *this* node (as opposed to
    // `capabilities`, which describes the whole driver and may include capabilities that
    // belong to a sibling node).
    let caps = if capability.capabilities & V4L2_CAP_DEVICE_CAPS != 0 {
        capability.device_caps
    } else {
        capability.capabilities
    };
    if let Some(problem) = caps_problem(caps) {
        return Err(io::Error::other(format!(
            "{device}: driver {:?} card {:?} is not a usable capture node ({caps:#010x}): \
             {problem}",
            c_string(&capability.driver),
            c_string(&capability.card),
        )));
    }
    Ok(capability)
}

/// `VIDIOC_S_FMT` to NV12 at `width`x`height` through the multiplanar API, and the format the
/// driver actually settled on.
///
/// Three properties of the answer are load-bearing for the linear copy in [`Camera::copy_y`],
/// and a driver that breaks any of them is refused rather than misread:
///
/// * `num_planes == 1` — with a split format the chroma is a different allocation and "the
///   first `width * height` bytes of the mapping" is no longer the whole story;
/// * `bytesperline == width` — a padded stride makes the luma rows non-contiguous;
/// * `width`/`height`/`pixelformat` are what was asked for — the caller sized its output slice
///   and its file from them. The driver may still round (the sensor decides), so the answer is
///   read back out of the same struct instead of being assumed.
fn set_format(fd: c_int, device: &str, width: u32, height: u32) -> io::Result<V4l2PixFormatMplane> {
    let mut format = V4l2Format {
        kind: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
        pix_mp: V4l2PixFormatMplane {
            width,
            height,
            pixelformat: V4L2_PIX_FMT_NV12,
            field: V4L2_FIELD_ANY,
            ..V4l2PixFormatMplane::default()
        },
        tail: [0u8; 200 - size_of::<V4l2PixFormatMplane>()],
    };
    ioctl_rw(fd, VIDIOC_S_FMT, "VIDIOC_S_FMT", device, &mut format)?;
    let pix_mp = format.pix_mp;
    if pix_mp.pixelformat != V4L2_PIX_FMT_NV12 {
        return Err(io::Error::other(format!(
            "{device}: the driver answered pixelformat {:#010x} instead of NV12 \
             ({V4L2_PIX_FMT_NV12:#010x})",
            pix_mp.pixelformat
        )));
    }
    if pix_mp.width != width || pix_mp.height != height {
        return Err(io::Error::other(format!(
            "{device}: the driver answered {width}x{height} with {}x{}",
            pix_mp.width, pix_mp.height
        )));
    }
    if pix_mp.num_planes != PLANES as u8 {
        return Err(io::Error::other(format!(
            "{device}: NV12 came back with {} planes; this carrier copies the Y plane out of \
             a single contiguous plane",
            pix_mp.num_planes
        )));
    }
    let plane = pix_mp.plane_fmt[0];
    // 0 means "the driver did not state it", which is not a reason to refuse.
    if plane.bytesperline != 0 && plane.bytesperline != width {
        return Err(io::Error::other(format!(
            "{device}: NV12 came back with a {}-byte stride for a {width}-pixel row; a padded \
             Y plane is not copied linearly yet",
            plane.bytesperline
        )));
    }
    // Plane 0 has to hold at least the luma it claims to: 2073600 B for the default 1920x1080
    // capture (inside the 3110400 B an NV12 plane of that geometry needs), 518400 B for the
    // 960x540 mode (inside the 777600 B the board reports for it).
    let y_bytes = width as usize * height as usize;
    if plane.sizeimage != 0 && (plane.sizeimage as usize) < y_bytes {
        return Err(io::Error::other(format!(
            "{device}: plane 0 reports a {} B image, less than the {y_bytes} B Y plane",
            plane.sizeimage
        )));
    }
    Ok(pix_mp)
}

/// `VIDIOC_REQBUFS` for [`BUFFER_COUNT`] driver-owned MMAP buffers.
///
/// The driver may grant fewer than asked; that is refused instead of worked around, because
/// a queue smaller than the one this module was measured with changes the streaming
/// behaviour `capture_y` is built on (there must be a buffer left to fill during a copy).
fn request_buffers(fd: c_int, device: &str) -> io::Result<()> {
    let mut request = V4l2Requestbuffers {
        count: BUFFER_COUNT,
        kind: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
        memory: V4L2_MEMORY_MMAP,
        ..V4l2Requestbuffers::default()
    };
    ioctl_rw(fd, VIDIOC_REQBUFS, "VIDIOC_REQBUFS", device, &mut request)?;
    if request.count != BUFFER_COUNT {
        return Err(io::Error::other(format!(
            "{device}: asked for {BUFFER_COUNT} MMAP buffers, the driver granted {}",
            request.count
        )));
    }
    Ok(())
}

/// `VIDIOC_QUERYBUF` on buffer `index`, then map plane 0 where the driver said it lives.
fn map_buffer(fd: c_int, device: &str, index: u32) -> io::Result<MappedBuffer> {
    // Owned here and alive for the whole call: `QUERYBUF` writes plane 0's length and offset
    // into it (see [`plane_array_member`]).
    let mut planes = [V4l2Plane::default(); PLANES];
    let mut query = V4l2Buffer {
        index,
        kind: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
        memory: V4L2_MEMORY_MMAP,
        length: PLANES as u32,
        m: plane_array_member(&mut planes),
        ..V4l2Buffer::default()
    };
    ioctl_rw(fd, VIDIOC_QUERYBUF, "VIDIOC_QUERYBUF", device, &mut query)?;

    let plane = planes[0];
    if plane.length == 0 {
        return Err(io::Error::other(format!(
            "{device}: plane 0 of buffer {index} reports a 0-byte length"
        )));
    }
    // The offset is plane 0's, not the buffer's: in the multiplanar API `buffer.m` holds the
    // plane array's address, so there is no per-buffer offset to read. A 64-bit `off_t` (musl
    // always, and any 64-bit build) cannot lose a `u32`; a 32-bit `off_t` can, and a wrapped
    // page offset would map the wrong pages, so that case is refused rather than cast.
    if u64::from(plane.mem_offset) > OffT::MAX as u64 {
        return Err(io::Error::other(format!(
            "{device}: plane 0 of buffer {index} sits at offset {}, which does not fit this \
             platform's off_t",
            plane.mem_offset
        )));
    }
    let offset = plane.mem_offset as OffT;
    let length = plane.length as usize;
    // SAFETY: `mmap` is the C library's entry point (declared above) with the signature Linux
    // and musl/glibc share. The arguments are this video node's fd (open for the whole life
    // of the mapping, since `Camera` owns it) and the length/offset `QUERYBUF` reported for
    // plane 0 of one MMAP buffer, so the kernel is asked for exactly the pages it owns.
    let mapped = unsafe {
        mmap(
            ptr::null_mut(),
            length,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            fd,
            offset,
        )
    };
    if mapped as isize == MAP_FAILED {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("{device}: cannot map {length} B of buffer {index}: {error}"),
        ));
    }
    Ok(MappedBuffer {
        ptr: mapped,
        len: length,
    })
}

/// `VIDIOC_QBUF`: put buffer `index` in the driver's incoming queue.
///
/// `plane_length` is what `QUERYBUF` reported for plane 0. The kernel reads the plane array,
/// so it is a live local here too. The driver does not validate a per-plane `length` for
/// capture buffers, but sending the real number keeps the request honest, and the same helper
/// serves the requeue inside [`Camera::capture_y`].
fn queue_buffer(fd: c_int, device: &str, index: u32, plane_length: u32) -> io::Result<()> {
    let mut planes = [V4l2Plane {
        length: plane_length,
        ..V4l2Plane::default()
    }; PLANES];
    let mut buffer = V4l2Buffer {
        index,
        kind: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
        memory: V4L2_MEMORY_MMAP,
        length: PLANES as u32,
        m: plane_array_member(&mut planes),
        ..V4l2Buffer::default()
    };
    ioctl_rw(fd, VIDIOC_QBUF, "VIDIOC_QBUF", device, &mut buffer)
}

/// `VIDIOC_DQBUF`: the index of the next filled buffer, and its plane's `bytesused`.
fn dequeue(fd: c_int, device: &str) -> io::Result<(u32, u32)> {
    // `DQBUF` writes plane 0's `bytesused` into this array; it is read back here and nowhere
    // else, which is why the byte count travels out as a return value rather than through the
    // buffer struct.
    let mut planes = [V4l2Plane::default(); PLANES];
    let mut frame = V4l2Buffer {
        kind: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
        memory: V4L2_MEMORY_MMAP,
        length: PLANES as u32,
        m: plane_array_member(&mut planes),
        ..V4l2Buffer::default()
    };
    ioctl_rw(fd, VIDIOC_DQBUF, "VIDIOC_DQBUF", device, &mut frame)?;
    Ok((frame.index, planes[0].bytesused))
}

/// `VIDIOC_STREAMON`: the sensor starts writing into the queued buffers.
fn stream_on(fd: c_int, device: &str) -> io::Result<()> {
    let mut kind: c_int = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE as c_int;
    ioctl_rw(fd, VIDIOC_STREAMON, "VIDIOC_STREAMON", device, &mut kind)
}

/// A NUL-padded kernel string (the `__u8 x[16]`/`[32]` members) as a `&str` for messages.
///
/// Loses bytes that are not UTF-8 (a driver is free to put anything there) rather than
/// failing: this is only ever used inside an error line.
fn c_string(bytes: &[u8]) -> &str {
    let text = bytes.split(|byte| *byte == 0).next().unwrap_or(bytes);
    core::str::from_utf8(text).unwrap_or("<not utf8>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonblocking_mode_only_adds_the_nonblocking_status_bit() {
        assert_eq!(O_NONBLOCK, 0x0000_0800);
        assert_eq!(nonblocking_flags(0), O_NONBLOCK);
        assert_eq!(nonblocking_flags(O_NONBLOCK), O_NONBLOCK);
        let flags = 0x0000_0042 | 0x0000_0400;
        assert_eq!(nonblocking_flags(flags), flags | O_NONBLOCK);
    }

    #[test]
    fn with_nonblocking_restores_original_flags_after_success() {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .expect("/dev/null");
        let fd = file.as_raw_fd();
        let original = file_flags(fd, "/dev/null").expect("read original flags");
        let original = original & !O_NONBLOCK;
        set_file_flags(fd, original, "/dev/null").expect("clear nonblocking");

        with_nonblocking(fd, "/dev/null", || {
            assert_eq!(
                file_flags(fd, "/dev/null").expect("read active flags"),
                nonblocking_flags(original)
            );
            Ok(())
        })
        .expect("successful operation");

        assert_eq!(
            file_flags(fd, "/dev/null").expect("read restored flags"),
            original
        );
    }

    #[test]
    fn with_nonblocking_restores_original_flags_after_an_error() {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .expect("/dev/null");
        let fd = file.as_raw_fd();
        let original = file_flags(fd, "/dev/null").expect("read original flags");
        let original = original & !O_NONBLOCK;
        set_file_flags(fd, original, "/dev/null").expect("clear nonblocking");

        let error = with_nonblocking(fd, "/dev/null", || {
            Err::<(), _>(io::Error::other("sentinel drain failure"))
        })
        .expect_err("the operation error must survive restoration");

        assert!(error.to_string().contains("sentinel drain failure"));
        assert_eq!(
            file_flags(fd, "/dev/null").expect("read restored flags"),
            original
        );
    }

    #[test]
    fn bounded_drain_stops_at_buffer_count_and_requeues_in_order() {
        let mut dequeue_calls = 0;
        let mut requeued = Vec::new();
        drain_buffers(
            || {
                if dequeue_calls == BUFFER_COUNT {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                let index = dequeue_calls;
                dequeue_calls += 1;
                Ok(index)
            },
            |index| {
                requeued.push(index);
                Ok(())
            },
        )
        .expect("bounded drain succeeds");

        assert_eq!(dequeue_calls, BUFFER_COUNT);
        assert_eq!(requeued, (0..BUFFER_COUNT).collect::<Vec<_>>());
    }

    #[test]
    fn drain_requeues_collected_buffers_after_a_dequeue_error() {
        let mut dequeue_calls = 0;
        let mut requeued = Vec::new();
        let error = drain_buffers(
            || {
                dequeue_calls += 1;
                if dequeue_calls == 1 {
                    Ok(3)
                } else {
                    Err(io::Error::other("first dequeue failure"))
                }
            },
            |index| {
                requeued.push(index);
                Err(io::Error::other("later requeue failure"))
            },
        )
        .expect_err("the dequeue failure must survive cleanup");

        assert!(error.to_string().contains("first dequeue failure"));
        assert_eq!(requeued, [3]);
    }

    #[test]
    fn drain_requeues_every_buffer_and_keeps_the_first_requeue_error() {
        let mut next = 0;
        let mut requeued = Vec::new();
        let error = drain_buffers(
            || {
                if next == BUFFER_COUNT {
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                } else {
                    let index = next;
                    next += 1;
                    Ok(index)
                }
            },
            |index| {
                requeued.push(index);
                Err(io::Error::other(if index == 0 {
                    "first requeue failure"
                } else {
                    "later requeue failure"
                }))
            },
        )
        .expect_err("the first requeue failure must survive later cleanup");

        assert!(error.to_string().contains("first requeue failure"));
        assert_eq!(requeued, (0..BUFFER_COUNT).collect::<Vec<_>>());
    }

    /// The design and implementation constants this module claims, restated where a host test
    /// can see them: the `const _` assertions above already fail the build, but these names
    /// make the numbers appear in test output instead of in a reviewer's head.
    ///
    /// This is also the multiplanar receipt: `v4l2_pix_format_mplane` (192 B) still fits the
    /// `v4l2_format` union and `v4l2_plane`'s pointer member is still one word, so not one
    /// request number moved when the capture path went multiplanar.
    #[test]
    fn the_ioctl_numbers_are_the_32_bit_kernels() {
        assert_eq!(VIDIOC_QUERYCAP, 0x8068_5600);
        assert_eq!(VIDIOC_S_FMT, 0xC0CC_5605);
        assert_eq!(VIDIOC_REQBUFS, 0xC014_5608);
        assert_eq!(VIDIOC_QUERYBUF, 0xC044_5609);
        assert_eq!(VIDIOC_QBUF, 0xC044_560F);
        assert_eq!(VIDIOC_DQBUF, 0xC044_5611);
        assert_eq!(VIDIOC_STREAMON, 0x4004_5612);
        assert_eq!(VIDIOC_STREAMOFF, 0x4004_5613);
    }

    /// The board's own answer, `v4l2-ctl -d /dev/video11 --info`: `Device Caps 0x04201000` —
    /// multiplanar capture, streaming, extended pixel format, device-caps present. This must
    /// pass, because it is the shape this module is written for.
    #[test]
    fn the_boards_caps_are_accepted() {
        // v4l2-ctl prints the driver-wide value and the per-node value; both are the same
        // node as far as the bits that matter go.
        assert_eq!(caps_problem(0x0420_1000), None);
        assert_eq!(caps_problem(0x8420_1000), None);
    }

    /// Each way a node can be the wrong shape is named, so the one line on the board says what
    /// is wrong instead of "not supported".
    #[test]
    fn the_wrong_shapes_are_refused_by_name() {
        // Single-planar capture with streaming: the shape this carrier does not implement.
        let single = caps_problem(0x0400_0001).expect("single-planar is not accepted");
        assert!(single.contains("single-planar"), "{single}");
        assert!(single.contains("V4L2_CAP_VIDEO_CAPTURE"), "{single}");
        // Multiplanar capture without streaming.
        let no_stream = caps_problem(0x0000_1000).expect("no streaming is not accepted");
        assert!(no_stream.contains("V4L2_CAP_STREAMING"), "{no_stream}");
        // Neither capture bit (a metadata or parameter node).
        let neither = caps_problem(0x0400_0000).expect("not a capture node");
        assert!(neither.contains("MPLANE"), "{neither}");
        // What the first board run actually hit: `0x04201000` carries no
        // `V4L2_CAP_VIDEO_CAPTURE` (single-planar) bit, so the old check — which required that
        // bit — refused a perfectly good multiplanar node. Both halves are asserted here so the
        // regression cannot come back silently.
        assert_eq!(0x0420_1000 & V4L2_CAP_VIDEO_CAPTURE, 0);
        assert_eq!(caps_problem(0x0420_1000), None);
        // And the board's number with the mplane bit cleared has no capture bit at all, which
        // the "does not offer MPLANE" branch names.
        let without_mplane = 0x0420_1000 & !V4L2_CAP_VIDEO_CAPTURE_MPLANE;
        assert_eq!(without_mplane, 0x0420_0000);
        assert!(caps_problem(without_mplane).is_some());
    }

    /// The buffer type is 9, not 1, and the capability bit is 0x1000, not 0x1 — a swapped pair
    /// would type-check and then ask the driver for the wrong queue.
    #[test]
    fn the_multiplanar_type_and_capability_are_their_own_values() {
        assert_eq!(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, 9);
        assert_eq!(V4L2_CAP_VIDEO_CAPTURE_MPLANE, 0x0000_1000);
        assert_ne!(V4L2_CAP_VIDEO_CAPTURE_MPLANE, V4L2_CAP_VIDEO_CAPTURE);
        assert_eq!(V4L2_CAP_STREAMING, 0x0400_0000);
        // The board's device caps are exactly mplane + streaming + ext-pix (+ the device-caps
        // bit in the driver-wide value).
        assert_eq!(
            0x0420_1000,
            V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING | 0x0020_0000
        );
        assert_eq!(0x8420_1000, 0x0420_1000 | V4L2_CAP_DEVICE_CAPS);
    }

    /// 960x540 NV12: 777600 B for the frame, 518400 B for the luma half — the pair
    /// `v4l2-ctl --get-fmt-video` reports for plane 0 on this board, and the reason
    /// `--capture-frame` writes 518400 B per frame out of a 777600 B mapping.
    #[test]
    fn a_960x540_frame_is_777600_bytes_with_a_518400_byte_y_plane() {
        let y_bytes = 960 * 540;
        assert_eq!(y_bytes, 518_400);
        assert_eq!(y_bytes + y_bytes / 2, 777_600);
        assert_eq!(777_600usize, 960 * 540 * 3 / 2);
        // One plane, one 960-byte row, no padding.
        assert_eq!(PLANES, 1);
    }

    /// The default capture is the **sensor's own aspect ratio**, and the numbers the bring-up
    /// measured for it. Nothing here touches a device: this is the constant pair the preview, the
    /// frame dump and the driver request all read, so a change to it has to be deliberate.
    #[test]
    fn the_default_capture_keeps_the_sensors_native_16_by_9() {
        assert_eq!((DEFAULT_WIDTH, DEFAULT_HEIGHT), (1920, 1080));
        // Exactly 16:9, which is what makes it native — not an approximation of it.
        assert_eq!(DEFAULT_WIDTH * 9, DEFAULT_HEIGHT * 16);
        // The Y plane the frame dump allocates, and the NV12 plane 0 that holds it.
        let y_bytes = DEFAULT_WIDTH as usize * DEFAULT_HEIGHT as usize;
        assert_eq!(y_bytes, 2_073_600);
        assert_eq!(y_bytes + y_bytes / 2, 3_110_400);
        // One row is one `bytesperline`, with no padding to reconcile: the linear copy of the
        // first `width * height` bytes depends on it.
        assert_eq!(PLANES, 1);
    }

    /// `NV12` is a four-character code, least significant byte first.
    #[test]
    fn nv12_is_the_fourcc_the_kernel_expects() {
        assert_eq!(V4L2_PIX_FMT_NV12, 0x3231_564E);
        assert_eq!(&V4L2_PIX_FMT_NV12.to_le_bytes(), b"NV12");
    }

    /// A device that is not there is a message, not a panic and not a hang — and a host has no
    /// `/dev/video*`, so this is the one `open` path a host can prove.
    #[test]
    fn a_missing_device_is_one_line_of_error() {
        let error = Camera::open("/dev/shlosilo-no-such-camera", 960, 540)
            .expect_err("there is no such video node");
        let message = error.to_string();
        assert!(
            message.contains("/dev/shlosilo-no-such-camera"),
            "{message}"
        );
        assert!(message.contains("cannot open"), "{message}");
    }

    /// A zero dimension is refused before the device is touched, so the error names the
    /// geometry rather than whatever `/dev/video0` happens to be on the machine.
    #[test]
    fn a_zero_sized_frame_is_refused_by_name() {
        let error = Camera::open("/dev/shlosilo-no-such-camera", 0, 540)
            .expect_err("a 0-pixel-wide frame makes no sense");
        assert!(error.to_string().contains("0x540"), "{error}");
    }

    /// Kernel strings are NUL-padded, and the padding must not reach an error line. The driver
    /// string on this board is the 8-byte `rkisp_v7` inside a 16-byte field.
    #[test]
    fn kernel_strings_stop_at_the_first_nul() {
        let mut driver = [0u8; 16];
        driver[..8].copy_from_slice(b"rkisp_v7");
        assert_eq!(c_string(&driver), "rkisp_v7");
        assert_eq!(c_string(b"rkisp\0spi"), "rkisp");
        assert_eq!(c_string(&[]), "");
    }

    /// The two control ioctls, as `_IOWR('V', 27|28, struct v4l2_control)` computes them and as
    /// the compile probe read them out of the real `<linux/videodev2.h>` — for armv7 and for
    /// x86-64, which agree here because the struct holds no pointer and no `long`.
    #[test]
    fn the_control_ioctls_are_the_ones_the_header_defines() {
        assert_eq!(VIDIOC_G_CTRL, 0xC008_561B);
        assert_eq!(VIDIOC_S_CTRL, 0xC008_561C);
        assert_eq!(size_of::<V4l2Control>(), 8);
        // The size really is in the number: an 8-byte argument is `_IOC_SIZEBITS << 16`.
        assert_eq!((VIDIOC_G_CTRL >> 16) & 0x3FFF, 8);
        // And the direction pair is read|write (`_IOWR`), not read-only: the kernel answers
        // in the same struct it takes the id from.
        assert_eq!(VIDIOC_G_CTRL >> 30, 3);
        assert_eq!(VIDIOC_S_CTRL >> 30, 3);
        assert_ne!(VIDIOC_G_CTRL, VIDIOC_S_CTRL);
    }

    /// The two control ids are the classes' own arithmetic, and they are not the numbers a
    /// guess would produce: exposure is the 18th user-class control, analogue gain the 4th of
    /// the image-source class.
    #[test]
    fn the_control_ids_are_the_ones_the_header_defines() {
        assert_eq!(V4L2_CID_EXPOSURE, 0x0098_0911);
        assert_eq!(V4L2_CID_ANALOGUE_GAIN, 0x009E_0903);
        assert_eq!(V4L2_CID_EXPOSURE, V4L2_CID_BASE + 17);
        assert_eq!(V4L2_CID_ANALOGUE_GAIN, V4L2_CID_IMAGE_SOURCE_CLASS_BASE + 3);
        // The ranges the board's control reports, and the shape they have: 128 is 1x gain.
        assert_eq!((EXPOSURE_MIN, EXPOSURE_MAX), (1, 1624));
        assert_eq!((GAIN_MIN, GAIN_MAX), (128, 99_614));
        assert_eq!(GAIN_MIN, 128);
    }

    /// A subdev node that is not there is one line naming the path, like every other node this
    /// carrier opens, and a host has none.
    #[test]
    fn a_missing_sensor_node_is_one_line_of_error() {
        let error = SensorControls::open("/dev/shlosilo-no-such-subdev")
            .expect_err("there is no such subdev node");
        let message = error.to_string();
        assert!(
            message.contains("/dev/shlosilo-no-such-subdev"),
            "{message}"
        );
        assert!(message.contains("cannot open"), "{message}");
    }

    /// The range check runs before the ioctl, so a controller bug is a message about the value
    /// instead of an `EINVAL` from a node that never saw it. `/dev/null` accepts the open, so
    /// this proves the refusal happens on the value, not on the device.
    #[test]
    fn an_out_of_range_control_value_is_refused_by_name() {
        let mut controls = SensorControls {
            device: String::from("/dev/null"),
            file: OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/null")
                .expect("/dev/null"),
        };
        let error = controls
            .set_exposure(EXPOSURE_MAX + 1)
            .expect_err("1625 is past the sensor's ceiling");
        assert!(error.to_string().contains("V4L2_CID_EXPOSURE"), "{error}");
        assert!(error.to_string().contains("1625"), "{error}");
        assert!(error.to_string().contains("1..=1624"), "{error}");
        let error = controls
            .set_gain(GAIN_MIN - 1)
            .expect_err("127 is below 1x");
        assert!(
            error.to_string().contains("V4L2_CID_ANALOGUE_GAIN"),
            "{error}"
        );
        assert!(error.to_string().contains("128..=99614"), "{error}");
        // Zero is out of range too: the sensor's exposure starts at 1, not 0.
        assert!(controls.set_exposure(0).is_err());
        assert!(controls.set_gain(0).is_err());
    }
}
