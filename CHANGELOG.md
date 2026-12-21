# Changelog

## 0.3.0 - 2026-12-22

- Reads HID report descriptors, so it knows if a device can type even when no interface says "keyboard", and stops guessing about ones that can't. Works in the Linux command and in the firmware (still not run on a board).

## 0.2.0 - 2026-12-17

- New Linux command in `linux/`: runs the same checks on USB devices already plugged into a computer, no board needed.
- The firmware shares its report printing with the Linux command. Its output has not changed. Still not run on a board.

## 0.1.0 - 2026-12-13

- First version: USB host firmware for the ESP32-S3 that prints a device's descriptors and a BadUSB verdict, and sets the RGB LED.
- Verdict rules tested on the host with real descriptor bytes; firmware builds in CI. Not yet run on hardware.
