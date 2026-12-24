# PortSniff

**Plug a USB device you don't trust into this instead of your computer.** It tells you what the device really is.

A free USB stick can secretly be a keyboard, and type commands the moment you plug it in. PortSniff is firmware for a small ESP32-S3 board that takes the risk for you. It reads what the device says about itself and gives a verdict:

```
maker    "SanDisk"
product  "Cruzer Blade"
  interface 0: class 08 (mass storage)
  interface 1: class 03 (HID)
verdict  DANGER
  [DANGER] storage and keyboard/HID in one device: the classic BadUSB shape
  [WARNING] acts as a keyboard: it can type commands
```

(Shortened, and written from the code. See the limits.)

The board's light shows it too:

| Light | Meaning |
|---|---|
| green | nothing suspicious |
| yellow | careful: it can type, click or act as a network card |
| red | a storage stick that is also an input device |

It also tells you if a "charge-only" cable carries data after all.

## Try it without a board

The same checks run on a Linux computer, on devices that are already plugged in:

```bash
git clone https://github.com/srioo10/portsniff
cd portsniff
make -C linux
./linux/portsniff
```

This is for looking around. It can't protect you, because the device is already connected by then.

## Put it on a board

You need an ESP32-S3 board and ESP-IDF 5.3.

```bash
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

Most of these boards don't give power to the device you plug in, so you also need a powered OTG adapter. [Wiring, power and the light's pin](docs/details.md#hardware).

## Limits

- **The firmware builds and its checks are tested, but it hasn't run on a real board yet.** The Linux command has been used on real devices.
- A device can behave at first and turn into a keyboard later.
- It doesn't look at the files on a stick, or at anything behind a USB hub.

[Everything it checks](docs/details.md)

[MIT licence](LICENSE)
