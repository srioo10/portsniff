// Pure verdict logic: raw USB descriptor bytes in, findings out. No ESP-IDF deps,
// so test/ builds it with plain gcc.
#pragma once
#include <stddef.h>
#include <stdint.h>

typedef enum { PS_OK, PS_NOTE, PS_WARN, PS_DANGER } ps_level_t;

// What we saw on the device, one bit per kind of thing.
enum {
    PS_F_DATA      = 1u << 0,  // it enumerated at all
    PS_F_STORAGE   = 1u << 1,
    PS_F_KEYBOARD  = 1u << 2,  // HID, boot protocol keyboard
    PS_F_MOUSE     = 1u << 3,  // HID, boot protocol mouse
    PS_F_HID_OTHER = 1u << 4,  // HID without a boot protocol: could still be a keyboard
    PS_F_SERIAL    = 1u << 5,  // CDC serial/modem
    PS_F_NETWORK   = 1u << 6,  // CDC-ECM/NCM/EEM, RNDIS
    PS_F_VENDOR    = 1u << 7,
    PS_F_HUB       = 1u << 8,
    PS_F_OTHER     = 1u << 9,  // audio, video, printer, ...
    PS_F_MALFORMED = 1u << 10, // broken or unreadable descriptors
    PS_F_HID_KNOWN = 1u << 11, // every HID report descriptor was read, and none can type
    PS_F_HIDDEN    = 1u << 12, // it can type, but no interface says "keyboard"
    PS_F_MEDIA     = 1u << 13, // volume, play and launch keys
};
#define PS_F_HID (PS_F_KEYBOARD | PS_F_MOUSE | PS_F_HID_OTHER | PS_F_HID_KNOWN | PS_F_MEDIA)

#define PS_MAX_FINDINGS 16

typedef struct {
    ps_level_t level;
    const char *text;
} ps_finding_t;

typedef struct {
    ps_level_t level;  // worst finding
    int n;
    ps_finding_t findings[PS_MAX_FINDINGS];
} ps_verdict_t;

// Flags for one class triple (from an interface or the device descriptor).
uint32_t ps_class_flags(uint8_t cls, uint8_t sub, uint8_t proto);

// Device descriptor (18 bytes): flags from bDeviceClass, plus PS_F_DATA.
uint32_t ps_device_flags(const uint8_t *dev, size_t len);

// Walk interface descriptors of one configuration descriptor.
// Returns the next interface descriptor at or after *off, or NULL at the end.
// Sets *bad when a descriptor is broken or the buffer is shorter than wTotalLength.
const uint8_t *ps_next_intf(const uint8_t *cfg, size_t len, size_t *off, int *bad);

// OR of ps_class_flags over every interface (all alt settings) in one configuration.
uint32_t ps_config_flags(const uint8_t *cfg, size_t len);

// What a HID interface can really send, from its report descriptor: keyboard, mouse,
// media keys, or 0 for anything else. The class codes are only what it says it is.
uint32_t ps_report_flags(const uint8_t *rd, size_t len);

// How many HID interfaces one configuration has.
int ps_hid_count(const uint8_t *cfg, size_t len);

// Adds what `read` report descriptors said (`seen`) to a device with `hid` HID interfaces.
uint32_t ps_add_reports(uint32_t flags, uint32_t seen, int read, int hid);

// Apply the rule table.
void ps_judge(uint32_t flags, ps_verdict_t *out);

const char *ps_class_name(uint8_t cls);
const char *ps_level_name(ps_level_t level);

// USB string descriptor (UTF-16LE) to printable ASCII. The device controls these
// bytes, so anything outside 0x20..0x7e becomes '?' (no terminal escapes).
void ps_string_ascii(const uint8_t *str_desc, size_t len, char *out, size_t out_len);

// The report lines shared by the firmware and the Linux command.
void ps_print_config(const uint8_t *cfg, size_t len, int n, int total);
void ps_print_verdict(const ps_verdict_t *v);
