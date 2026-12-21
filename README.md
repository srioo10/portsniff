# PortSniff

PortSniff is firmware for an ESP32-S3 board that acts as a USB host. You plug an unknown USB device into it instead of into your computer, and it tells you what the device says it is before you trust it.

It answers three questions:

- Is this free pendrive, found USB stick or gifted gadget secretly a keyboard? A device that registers as a keyboard can type commands into your computer the moment you plug it in. This is the BadUSB / Rubber Ducky trick.
- Is this mouse, gamepad or dongle able to type, even though it never says "keyboard"? PortSniff reads the HID report descriptor, which lists what the device can really send.
- Does this cable carry data, or only power? A "charge-only" cable that lets a device enumerate is not charge-only.

## What it reports

For every device it prints, on the serial console:

- vendor and product ID, USB version, speed
- the manufacturer, product and serial strings (non-printable characters are replaced with `?`, so a device can't send terminal escape codes)
- every configuration the device offers, not just the one a computer would pick, with each interface's class, subclass and protocol
- a verdict, as a list of findings

It also sets the board's RGB LED:

| LED    | Meaning |
|--------|---------|
| blue   | waiting for a device |
| green  | nothing worse than a note, e.g. plain mass storage, or a serial adapter |
| yellow | warning: keyboard, mouse, unknown HID, network adapter, hub, or broken descriptors |
| red    | storage and HID in one device, the classic BadUSB shape |

The findings come from a rule table in `main/verdict.c`:

| Seen | Level | Why |
|------|-------|-----|
| storage plus any HID | danger | looks like a stick, types like a keyboard |
| HID boot keyboard (class 3, protocol 1) | warning | it can type commands |
| keys in the report descriptor, but no interface says "keyboard" | warning | it can type and isn't telling you |
| HID whose report descriptor couldn't be read | warning | it may still send keys |
| HID, all report descriptors read, no keys in them | note | a gamepad or a sensor, it can't type |
| media keys | note | volume, play, open an app |
| HID boot mouse | warning | it can click |
| CDC-ECM/NCM/EEM/MBIM, RNDIS | warning | a network adapter can reroute traffic (PoisonTap-style) |
| hub | warning | devices behind it are not checked |
| broken or unreadable descriptors | warning | real products rarely ship these |
| CDC serial | note | dev boards and modems |
| vendor specific | note | purpose unknown without its driver |
| anything else (audio, video, printer, ...) | note | listed in the report |
| mass storage and nothing else | ok | |
| enumerated at all | note | the cable and port carry data lines |

## Hardware

You need an ESP32-S3 board with the native USB pins (GPIO19 = D-, GPIO20 = D+) on a connector. The ESP32-S3-DevKitC-1 has two USB-C ports: "UART" (through a USB-to-serial chip) and "USB" (the S3's own USB peripheral). Connect the UART port to your laptop for power and the console. The device under test goes on the USB port, through a USB-C OTG adapter.

### The VBUS problem

A USB host must supply 5 V on VBUS to the device. The DevKitC-1 does not: its USB port's VBUS feeds the board through a diode and is never driven by the board. Plug a USB stick into it through an OTG adapter and nothing happens, because the stick gets no power.

Ways around it, from easiest:

1. A powered OTG adapter or Y-cable, which takes 5 V from a separate charger and passes D+/D- through.
2. A USB-A female breakout wired by hand: VBUS to the board's 5V pin, GND to GND, D+ to GPIO20, D- to GPIO19. The 5V pin carries the laptop's USB power from the UART port, minus a diode drop, which is enough for a stick or a keyboard.
3. Many third-party S3 boards have a solder jumper marked "USB-OTG" that connects the 5V rail to the USB port's VBUS. Bridging it works. With it bridged, don't plug that port into a computer, since both sides will drive VBUS.

None of these limit current. A shorted or malicious device can pull the 5 V rail down and reset the board. Put a polyfuse in the VBUS line if you build a permanent tester.

### LED pin

The onboard WS2812 is on GPIO 48 on DevKitC-1 v1.0 and GPIO 38 on v1.1. The default is 48. Change it with `idf.py menuconfig`, under "PortSniff". Set it to -1 if your board has no RGB LED.

## Build and flash

Needs ESP-IDF v5.3 (built with v5.3.1). If you don't have it, follow Espressif's [install guide](https://docs.espressif.com/projects/esp-idf/en/v5.3.1/esp32s3/get-started/index.html).

```sh
git clone https://github.com/srioo10/portsniff && cd portsniff
. $HOME/esp/esp-idf/export.sh
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor   # the UART port
```

The serial port name depends on the board's USB-to-serial chip: `/dev/ttyUSB0` or `/dev/ttyACM0` on Linux, `/dev/cu.usbserial-*` on macOS, `COMx` on Windows. Leave `monitor` with Ctrl-].

Because the S3's USB pins are busy being a host, the console stays on UART0, the "UART" port on the DevKitC-1.

The verdict logic has no ESP-IDF dependencies, so it is tested on the laptop with gcc, using descriptor bytes of real device types (a SanDisk Cruzer, a V-USB boot keyboard, a storage+keyboard composite, an Arduino Uno, a CH340 adapter, and broken descriptors):

```sh
make -C test
```

The same command tests the Linux command on made-up device folders. CI runs these tests (with AddressSanitizer and UBSan) and an `idf.py build` for the ESP32-S3 on every push. Nothing in CI touches hardware.

## Example output

This is expected output, written from the code. It has not been captured from hardware yet.

```
PortSniff ready. Plug a device into the USB-OTG port.

==== PortSniff report ====
device   0781:5567  USB 2.00  full speed
devclass class 00 (per interface) sub 00 proto 00
maker    "SanDisk"
product  "Cruzer Blade"
serial   "4C530001234567891234"
config 1 of 1: value 1, 250 mA
  interface 0 alt 0: class 08 (mass storage) sub 06 proto 50, 2 endpoints
  interface 1 alt 0: class 03 (HID) sub 01 proto 01, 1 endpoints
verdict  DANGER
  [DANGER] storage and keyboard/HID in one device: the classic BadUSB shape
  [WARNING] acts as a keyboard: it can type commands
  [NOTE] it enumerated, so this cable and port carry USB data, not just power
This is a check, not a guarantee: a device can change behavior later.
```

A real SanDisk stick shows only interface 0 and gets `[OK] plain mass storage only`. The keyboard interface here is what a BadUSB build dressed up as a SanDisk would add. The ESP32-S3 host runs at full speed, so high-speed sticks report "full speed".

## Without a board: the Linux command

The same checks also run on a Linux computer, on devices that are already plugged in:

```sh
make -C linux
./linux/portsniff                              # every USB device
./linux/portsniff /sys/bus/usb/devices/3-9     # just one
```

It reads the descriptors the kernel saved when the device was plugged in. It needs no root and sends nothing to the device. This is real output from a laptop's built-in webcam, with the serial number and most of the interface lines cut:

```
==== PortSniff report ====
path     /sys/bus/usb/devices/3-9
device   3277:0055  USB 2.01
devclass class ef (misc) sub 02 proto 01
maker    "Shinetech"
product  "USB2.0 FHD UVC WebCam"
config 1 of 1: value 1, 500 mA
  interface 0 alt 0: class 0e (video) sub 01 proto 00, 1 endpoints
  ...
  interface 4 alt 0: class fe (app specific) sub 01 proto 01, 0 endpoints
verdict  NOTE
  [NOTE] has other interface classes (see list above)
  [NOTE] it enumerated, so this cable and port carry USB data, not just power
```

It is not a safe way to test a device you don't trust. By the time it runs, the device is already connected to your computer, and a fake keyboard could have typed something. Keeping the device away from your computer is what the board is for.

## Testing a cable

Plug the cable into PortSniff and a known data device (a USB stick works) on the other end. If a report appears, the cable carries data. If the stick's light comes on but no report appears, the cable most likely has no data wires.

PortSniff is a host, so it can test cables and devices. It cannot tell whether a public charging socket has data lines; that needs the board to act as a USB device and wait to be enumerated, which v1 does not do.

## Limits

This is a check, not a guarantee.

- A device can enumerate as plain storage, wait, then disconnect and come back as a keyboard. PortSniff reports each enumeration, so watch the console for a second report, but it can't predict what a device will do later.
- A device can show different descriptors to different hosts. It can try to detect PortSniff and act harmless.
- The firmware can only read the report descriptors of the configuration in use. HID in another configuration stays "may still send keys".
- Firmware inside a device is not inspected. A storage-only verdict says nothing about the files on it.
- Hubs aren't followed, so anything behind a hub goes unchecked.
- A device that never answers a descriptor request hangs the check until you unplug it.

## Status

Version 0.3.0, a prototype. The Linux command has been run on real USB devices. The firmware builds and uses the same checks, but it has not yet been run on a board, so the firmware's example output above is written from the code, not captured.

## License

MIT, see [LICENSE](LICENSE).
