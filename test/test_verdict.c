// Host tests for main/verdict.c. Descriptors are byte-for-byte what these kinds
// of devices send (layouts from lsusb -v dumps of the same device types).
#include <stdio.h>
#include <string.h>
#include "verdict.h"

static int failures;

#define CHECK(cond)                                                    \
    do {                                                               \
        if (!(cond)) {                                                 \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            failures++;                                                \
        }                                                              \
    } while (0)

static int has(const ps_verdict_t *v, const char *needle)
{
    for (int i = 0; i < v->n; i++) {
        if (strstr(v->findings[i].text, needle)) return 1;
    }
    return 0;
}

// Judge a device descriptor plus any number of configurations.
static ps_verdict_t judge(const uint8_t *dev, const uint8_t *cfg, size_t cfg_len,
                          const uint8_t *cfg2, size_t cfg2_len)
{
    uint32_t flags = ps_device_flags(dev, 18) | ps_config_flags(cfg, cfg_len);
    if (cfg2) flags |= ps_config_flags(cfg2, cfg2_len);
    ps_verdict_t v;
    ps_judge(flags, &v);
    return v;
}

// SanDisk Cruzer Blade 0781:5567, bulk-only mass storage.
static const uint8_t SANDISK_DEV[] = {0x12, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40, 0x81,
                                      0x07, 0x67, 0x55, 0x00, 0x01, 0x01, 0x02, 0x03, 0x01};
static const uint8_t SANDISK_CFG[] = {
    0x09, 0x02, 0x20, 0x00, 0x01, 0x01, 0x00, 0x80, 0x64,
    0x09, 0x04, 0x00, 0x00, 0x02, 0x08, 0x06, 0x50, 0x00,  // MSC, SCSI, bulk-only
    0x07, 0x05, 0x81, 0x02, 0x00, 0x02, 0x00,
    0x07, 0x05, 0x02, 0x02, 0x00, 0x02, 0x00,
};

// Rubber-Ducky-like boot keyboard (V-USB style, 16c0:27db), low speed.
static const uint8_t DUCKY_DEV[] = {0x12, 0x01, 0x10, 0x01, 0x00, 0x00, 0x00, 0x08, 0xC0,
                                    0x16, 0xDB, 0x27, 0x00, 0x01, 0x01, 0x02, 0x00, 0x01};
static const uint8_t DUCKY_CFG[] = {
    0x09, 0x02, 0x22, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32,
    0x09, 0x04, 0x00, 0x00, 0x01, 0x03, 0x01, 0x01, 0x00,  // HID, boot, keyboard
    0x09, 0x21, 0x01, 0x01, 0x00, 0x01, 0x22, 0x3F, 0x00,  // HID descriptor
    0x07, 0x05, 0x81, 0x03, 0x08, 0x00, 0x0A,
};

// Composite: mass storage + boot keyboard in one config (BadUSB-style stick).
static const uint8_t COMBO_CFG[] = {
    0x09, 0x02, 0x39, 0x00, 0x02, 0x01, 0x00, 0x80, 0xFA,
    0x09, 0x04, 0x00, 0x00, 0x02, 0x08, 0x06, 0x50, 0x00,
    0x07, 0x05, 0x81, 0x02, 0x40, 0x00, 0x00,
    0x07, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00,
    0x09, 0x04, 0x01, 0x00, 0x01, 0x03, 0x01, 0x01, 0x00,
    0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x3F, 0x00,
    0x07, 0x05, 0x83, 0x03, 0x08, 0x00, 0x0A,
};

// Same storage+HID but the HID is non-boot (subclass 0, protocol 0), as many
// microcontroller BadUSB builds ship.
static const uint8_t COMBO_NONBOOT_CFG[] = {
    0x09, 0x02, 0x39, 0x00, 0x02, 0x01, 0x00, 0x80, 0xFA,
    0x09, 0x04, 0x00, 0x00, 0x02, 0x08, 0x06, 0x50, 0x00,
    0x07, 0x05, 0x81, 0x02, 0x40, 0x00, 0x00,
    0x07, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00,
    0x09, 0x04, 0x01, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00,
    0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x40, 0x00,
    0x07, 0x05, 0x83, 0x03, 0x40, 0x00, 0x01,
};

// Arduino Uno R3 (2341:0043): CDC-ACM serial, device class 0x02.
static const uint8_t UNO_DEV[] = {0x12, 0x01, 0x10, 0x01, 0x02, 0x00, 0x00, 0x08, 0x41,
                                  0x23, 0x43, 0x00, 0x01, 0x00, 0x01, 0x02, 0xDC, 0x01};
static const uint8_t UNO_CFG[] = {
    0x09, 0x02, 0x3E, 0x00, 0x02, 0x01, 0x00, 0xC0, 0x32,
    0x09, 0x04, 0x00, 0x00, 0x01, 0x02, 0x02, 0x01, 0x00,
    0x05, 0x24, 0x00, 0x10, 0x01,
    0x04, 0x24, 0x02, 0x06,
    0x05, 0x24, 0x06, 0x00, 0x01,
    0x07, 0x05, 0x82, 0x03, 0x08, 0x00, 0xFF,
    0x09, 0x04, 0x01, 0x00, 0x02, 0x0A, 0x00, 0x00, 0x00,
    0x07, 0x05, 0x04, 0x02, 0x40, 0x00, 0x01,
    0x07, 0x05, 0x83, 0x02, 0x40, 0x00, 0x01,
};

// CH340 USB-serial (1a86:7523): one vendor-specific interface.
static const uint8_t CH340_DEV[] = {0x12, 0x01, 0x10, 0x01, 0xFF, 0x00, 0x00, 0x08, 0x86,
                                    0x1A, 0x23, 0x75, 0x64, 0x02, 0x00, 0x02, 0x00, 0x01};
static const uint8_t CH340_CFG[] = {
    0x09, 0x02, 0x27, 0x00, 0x01, 0x01, 0x00, 0x80, 0x31,
    0x09, 0x04, 0x00, 0x00, 0x03, 0xFF, 0x01, 0x02, 0x00,
    0x07, 0x05, 0x82, 0x02, 0x20, 0x00, 0x00,
    0x07, 0x05, 0x02, 0x02, 0x20, 0x00, 0x00,
    0x07, 0x05, 0x81, 0x03, 0x08, 0x00, 0x01,
};

// Plain storage in config 1, keyboard hiding in config 2.
static const uint8_t TWO_CFG_DEV[] = {0x12, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40, 0x34,
                                      0x12, 0x78, 0x56, 0x00, 0x01, 0x01, 0x02, 0x03, 0x02};

static void test_sandisk(void)
{
    ps_verdict_t v = judge(SANDISK_DEV, SANDISK_CFG, sizeof SANDISK_CFG, NULL, 0);
    CHECK(v.level == PS_NOTE);  // the "carries data" note is the worst finding
    CHECK(has(&v, "plain mass storage only"));
    CHECK(has(&v, "carry USB data"));
    CHECK(!has(&v, "keyboard"));
}

static void test_ducky(void)
{
    ps_verdict_t v = judge(DUCKY_DEV, DUCKY_CFG, sizeof DUCKY_CFG, NULL, 0);
    CHECK(v.level == PS_WARN);
    CHECK(has(&v, "acts as a keyboard"));
    CHECK(!has(&v, "BadUSB"));
}

static void test_combo(void)
{
    ps_verdict_t v = judge(SANDISK_DEV, COMBO_CFG, sizeof COMBO_CFG, NULL, 0);
    CHECK(v.level == PS_DANGER);
    CHECK(has(&v, "BadUSB"));
    CHECK(has(&v, "acts as a keyboard"));
    CHECK(!has(&v, "plain mass storage only"));
}

static void test_combo_nonboot(void)
{
    ps_verdict_t v = judge(SANDISK_DEV, COMBO_NONBOOT_CFG, sizeof COMBO_NONBOOT_CFG, NULL, 0);
    CHECK(v.level == PS_DANGER);
    CHECK(has(&v, "may still send keystrokes"));
}

static void test_uno(void)
{
    ps_verdict_t v = judge(UNO_DEV, UNO_CFG, sizeof UNO_CFG, NULL, 0);
    CHECK(v.level == PS_NOTE);
    CHECK(has(&v, "serial/modem"));
}

static void test_ch340(void)
{
    ps_verdict_t v = judge(CH340_DEV, CH340_CFG, sizeof CH340_CFG, NULL, 0);
    CHECK(v.level == PS_NOTE);
    CHECK(has(&v, "vendor-specific"));
}

static void test_keyboard_in_second_config(void)
{
    ps_verdict_t v = judge(TWO_CFG_DEV, SANDISK_CFG, sizeof SANDISK_CFG, DUCKY_CFG, sizeof DUCKY_CFG);
    CHECK(v.level == PS_DANGER);
}

static void test_network(void)
{
    // ECM control interface: class 2, subclass 6 (PoisonTap-style gadget).
    CHECK(ps_class_flags(0x02, 0x06, 0x00) == PS_F_NETWORK);
    CHECK(ps_class_flags(0xEF, 0x04, 0x01) == PS_F_NETWORK);
    ps_verdict_t v;
    ps_judge(PS_F_DATA | PS_F_NETWORK, &v);
    CHECK(v.level == PS_WARN);
}

static void test_malformed(void)
{
    uint8_t zero_len[sizeof SANDISK_CFG];
    memcpy(zero_len, SANDISK_CFG, sizeof zero_len);
    zero_len[18] = 0x00;  // first endpoint bLength = 0, would loop forever if unchecked
    CHECK(ps_config_flags(zero_len, sizeof zero_len) & PS_F_MALFORMED);

    // wTotalLength claims more than we got.
    CHECK(ps_config_flags(SANDISK_CFG, 20) & PS_F_MALFORMED);
    // Truncated mid-way still reports the storage interface it did see.
    CHECK(ps_config_flags(SANDISK_CFG, 20) & PS_F_STORAGE);

    // Interface descriptor claiming a length that runs past the end.
    uint8_t overrun[] = {0x09, 0x02, 0x0C, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, 0x09, 0x04, 0x00};
    CHECK(ps_config_flags(overrun, sizeof overrun) & PS_F_MALFORMED);

    // Config descriptor whose own bLength is too small (here 1): must be flagged, not walked.
    uint8_t short_cfg[sizeof SANDISK_CFG];
    memcpy(short_cfg, SANDISK_CFG, sizeof short_cfg);
    short_cfg[0] = 0x01;
    CHECK(ps_config_flags(short_cfg, sizeof short_cfg) & PS_F_MALFORMED);

    ps_verdict_t v;
    ps_judge(ps_device_flags(SANDISK_DEV, 10), &v);
    CHECK(v.level == PS_WARN);
}

static void test_string_ascii(void)
{
    // "Cruzer" in UTF-16LE.
    const uint8_t s[] = {0x0E, 0x03, 'C', 0, 'r', 0, 'u', 0, 'z', 0, 'e', 0, 'r', 0};
    char out[32];
    ps_string_ascii(s, sizeof s, out, sizeof out);
    CHECK(strcmp(out, "Cruzer") == 0);

    // ESC [2J (clear screen) and a non-ASCII char must not reach the terminal raw.
    const uint8_t evil[] = {0x0C, 0x03, 0x1B, 0, '[', 0, '2', 0, 'J', 0, 0xE9, 0x00};
    ps_string_ascii(evil, sizeof evil, out, sizeof out);
    CHECK(strcmp(out, "?[2J?") == 0);

    // Output buffer smaller than the string.
    ps_string_ascii(s, sizeof s, out, 4);
    CHECK(strcmp(out, "Cru") == 0);

    // bLength larger than the buffer we actually have.
    const uint8_t lying[] = {0xFF, 0x03, 'A', 0, 'B', 0};
    ps_string_ascii(lying, sizeof lying, out, sizeof out);
    CHECK(strcmp(out, "AB") == 0);
}

static void test_lying_lengths(void)
{
    // Says it is 0 bytes long, with a keyboard behind it.
    const uint8_t zero[] = {9, 2, 0, 0, 1, 1, 0, 0x80, 0x32, 9, 4, 0, 0, 1, 3, 1, 1, 0};
    CHECK(ps_config_flags(zero, sizeof zero) & PS_F_MALFORMED);
    // One stray byte after the last descriptor.
    const uint8_t stray[] = {9, 2, 10, 0, 1, 1, 0, 0x80, 0x32, 5};
    CHECK(ps_config_flags(stray, sizeof stray) & PS_F_MALFORMED);
    // Class 0 and the "look at the interfaces" marker mean nothing on an interface itself.
    const uint8_t odd[] = {9, 2, 27, 0, 2, 1, 0, 0x80, 0x32, 9, 4, 0, 0, 0, 8, 6, 0x50, 0, 9, 4, 1, 0, 0, 0, 0, 0, 0};
    ps_verdict_t v = judge(SANDISK_DEV, odd, sizeof odd, NULL, 0);
    CHECK(has(&v, "other interface classes") && !has(&v, "plain mass storage only"));
}

int main(void)
{
    static const struct {
        const char *name;
        void (*fn)(void);
    } tests[] = {
        {"sandisk mass storage", test_sandisk},
        {"rubber-ducky-like keyboard", test_ducky},
        {"composite storage + keyboard", test_combo},
        {"composite storage + non-boot HID", test_combo_nonboot},
        {"arduino uno cdc-acm", test_uno},
        {"ch340 vendor serial", test_ch340},
        {"keyboard in second config", test_keyboard_in_second_config},
        {"network adapter", test_network},
        {"malformed descriptors", test_malformed},
        {"lying lengths and classes", test_lying_lengths},
        {"string sanitizing", test_string_ascii},
    };
    for (size_t i = 0; i < sizeof tests / sizeof tests[0]; i++) {
        int before = failures;
        tests[i].fn();
        printf("%s %s\n", failures == before ? "ok  " : "FAIL", tests[i].name);
    }
    printf("%d failure(s)\n", failures);
    return failures != 0;
}
