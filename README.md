

<div align="center">

# LibFPrint

*LibFPrint is part of the **[FPrint][Website]** project.*

<br/>

[![Button Website]][Website]
[![Button Documentation]][Documentation]

[![Button Supported]][Supported]
[![Button Unsupported]][Unsupported]

[![Button Contribute]][Contribute]
[![Button Contributors]][Contributors]

</div>

## TOD Informations

See https://gitlab.freedesktop.org/3v1n0/libfprint/-/blob/tod/README.tod.md

## What changed in this fork

This fork carries a working driver for the Goodix fingerprint sensor at
`27c6:55a4`, plus the pieces needed to build it, bundle it, and install it on a
machine that does not have OpenCV installed system-wide.

The driver started from a small Python reference implementation. That code showed
the USB command sequence, the TLS-PSK handshake, and the image format. The C
version follows the same path: open the device through GUsb, reset it, read the
OTP and calibration data, upload the MCU config, switch between FDT modes, start
an OpenSSL TLS-PSK session over memory BIOs, and decode the encrypted image into
an `FpImage`.

Matching is handled by SIGFM. It uses OpenCV's SIFT implementation, extracts a
descriptor set from each captured frame, and stores templates in `FpPrint` as a
`GVariant` byte array. The first version of the driver accepted every finger so
that capture could be tested first. That stub is gone now; verify and identify
both score real templates.

A second problem showed up during enrollment: this firmware's FDT-down reply can
return before a finger is actually on the sensor, so several enroll samples were
copies of the same frame. The driver now compares each frame against the
calibration background and waits for a real change before accepting a capture.
After a good sample, it waits for the finger to leave before asking for the next
one. `fprintd-enroll` reports that as `enroll-remove-and-retry`; it does not have
a Y/n prompt of its own. The prompt in `examples/enroll.c` is a separate tool.

Calibration and post-processing still need some more tweaking and testing. The
current rules are good enough to make capture usable, but they have not been
tuned across enough fingers, sensors, and room conditions yet. If a touch is
accepted too easily or rejected too often, that is the first place to look.

The PSK and firmware checks from the reference scripts are deliberately left
out. This driver assumes the sensor is already provisioned and only handles the
normal capture path.

## Source layout

- `libfprint/drivers/goodixtls/goodixtls.c`: USB protocol, TLS session, capture, and libfprint callbacks.
- `libfprint/drivers/goodixtls/goodixtls-match.c`: SIGFM wrapper, template serialization, and scoring.
- `libfprint/sigfm/`: SIGFM implementation copied from the upstream reference and kept in C++.
- `scripts/bundle-runtime-libs.sh`: copies the built binaries and their shared libraries into `release/`.
- `install-release.sh`: installs `release/` into `/opt/libfprint-tod/libs` and restarts `fprintd`. Read it before running it; it replaces the existing library directory.
- `examples/`: small test binaries for enroll, verify, identify, and device listing.

## Building

The development container image needs `libopencv-dev` because SIGFM is compiled
with OpenCV 4. A typical setup looks like this:

```sh
podman run -d --name libfprint-build --security-opt label=disable \
  -v "$PWD":/workspace localhost/libfprint:dev sleep infinity

podman exec libfprint-build sh -c \
  'cd /workspace && meson setup builddir -Ddrivers=goodixtls -Dtod=true && meson compile -C builddir'
```

For a release build, use a separate build directory and point the bundling script
at it:

```sh
podman exec libfprint-build sh -c \
  'cd /workspace && meson setup builddir-release -Ddrivers=goodixtls -Dtod=true --buildtype release && meson compile -C builddir-release'

BUILDDIR=builddir-release ./scripts/bundle-runtime-libs.sh
```

The script defaults to `CONTAINER=libfprint-build` and writes to `release/` in
this source tree. It collects the shared libraries with `ldd` inside the
container, so the bundled binaries can run on the host without installing
`libopencv-dev` there. The wrapper scripts in `release/` set `LD_LIBRARY_PATH`
for you. If you run a binary directly, use one of these forms:

```sh
LD_LIBRARY_PATH=release ./release/fprint-list-supported-devices
./release/run-with-bundle.sh ./release/identify
```

To check that the driver is registered, run:

```sh
LD_LIBRARY_PATH=release ./release/fprint-list-supported-devices | grep 55a4
```

You should see `27c6:55a4` listed with the Goodix TLS driver.

## Installing and testing

Copy the contents of `release/` into the library directory used by `fprintd`, or
run `install-release.sh` if that matches your setup. Restart `fprintd` after the
copy so it loads the new library.

A normal test session is:

```sh
fprintd-enroll
fprintd-verify
fprintd-list $USER
```

Enrollment asks for several samples and waits for the finger to leave between
them. Verification retries a few times when the touch is weak. If the sensor
already has a stored print from an older library, remove it and enroll again so
the stored templates use the SIGFM format.

## History

**LibFPrint** was originally developed as part of an
academic project at the **[University Of Manchester]**.

It aimed to hide the differences between consumer
fingerprint scanners and provide a single uniform
API to application developers.

## Goal

The ultimate goal of the **FPrint** project is to make
fingerprint scanners widely and easily usable under
common Linux environments.

## License

`Section 6` of the license states that for compiled works that use
this library, such works must include **LibFPrint** copyright notices
alongside the copyright notices for the other parts of the work.

**LibFPrint** includes code from **NIST's** **[NBIS]** software distribution.

We include **Bozorth3** from the **[US Export Controlled]**
distribution, which we have determined to be fine
being shipped in an open source project.

## Get in *touch*

 - [IRC] - `#fprint` @ `irc.oftc.net`
 - [Matrix] - `#fprint:matrix.org` bridged to the IRC channel
 - [MailingList] - low traffic, not much used these days

<br/>

<div align="right">

[![Badge License]][License]

</div>


<!----------------------------------------------------------------------------->

[Documentation]: https://fprint.freedesktop.org/libfprint-dev/
[Contributors]: https://gitlab.freedesktop.org/libfprint/libfprint/-/graphs/master
[Unsupported]: https://gitlab.freedesktop.org/libfprint/wiki/-/wikis/Unsupported-Devices
[Supported]: https://fprint.freedesktop.org/supported-devices.html
[Website]: https://fprint.freedesktop.org/
[MailingList]: https://lists.freedesktop.org/mailman/listinfo/fprint
[IRC]: ircs://irc.oftc.net:6697/#fprint
[Matrix]: https://matrix.to/#/#fprint:matrix.org

[Contribute]: ./HACKING.md
[License]: ./COPYING

[University Of Manchester]: https://www.manchester.ac.uk/
[US Export Controlled]: https://fprint.freedesktop.org/us-export-control.html
[NBIS]: http://fingerprint.nist.gov/NBIS/index.html


<!---------------------------------[ Badges ]---------------------------------->

[Badge License]: https://img.shields.io/badge/License-LGPL2.1-015d93.svg?style=for-the-badge&labelColor=blue


<!---------------------------------[ Buttons ]--------------------------------->

[Button Documentation]: https://img.shields.io/badge/Documentation-04ACE6?style=for-the-badge&logoColor=white&logo=BookStack
[Button Contributors]: https://img.shields.io/badge/Contributors-FF4F8B?style=for-the-badge&logoColor=white&logo=ActiGraph
[Button Unsupported]: https://img.shields.io/badge/Unsupported_Devices-EF2D5E?style=for-the-badge&logoColor=white&logo=AdBlock
[Button Contribute]: https://img.shields.io/badge/Contribute-66459B?style=for-the-badge&logoColor=white&logo=Git
[Button Supported]: https://img.shields.io/badge/Supported_Devices-428813?style=for-the-badge&logoColor=white&logo=AdGuard
[Button Website]: https://img.shields.io/badge/Homepage-3B80AE?style=for-the-badge&logoColor=white&logo=freedesktopDotOrg
